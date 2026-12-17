#include "roles.h"

#include "control.h"
#include "crypto.h"
#include "proto.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
#include <sstream>
#include <thread>
#include <unordered_map>

namespace {

struct NonceCache {
  std::mutex mu;
  std::unordered_map<std::string, int64_t> seen;
  bool check(const std::string& n, int64_t now) {
    if (n.size() < 16) return false;
    std::lock_guard<std::mutex> lk(mu);
    for (auto it = seen.begin(); it != seen.end();) {
      if (it->second < now - 180)
        it = seen.erase(it);
      else
        ++it;
    }
    if (seen.count(n)) return false;
    seen[n] = now;
    return true;
  }
};

struct Pending {
  std::string client_id;
  Socket pub;
  std::mutex mu;
  std::condition_variable cv;
  Socket data;
  bool ready = false;
  bool aborted = false;
};

struct Session : std::enable_shared_from_this<Session> {
  std::string client_id;
  std::string token;
  uint8_t session_id[16] {};
  Socket ctrl;
  SecureChan chan;
  std::atomic<int> conns{0};
  std::atomic<bool> alive{true};
  std::mutex fwd_mu;
  std::vector<sock_t> fwds;
};

struct Tunnel {
  uint16_t port = 0;
  std::string client_id;
  Socket listener;
  std::thread th;
  std::shared_ptr<Session> sess;
  std::mutex mu;
  std::atomic<bool> stop{false};
};

struct ServerState {
  ServerConfig cfg;
  std::map<std::string, ClientRecord> clients;
  NonceCache nonces;
  std::mutex mu;
  std::map<uint16_t, std::shared_ptr<Tunnel>> tunnels;
  std::map<std::string, std::shared_ptr<Session>> sessions;  // hex session
  std::map<std::string, std::shared_ptr<Pending>> pending;
  int max_conns = 32;
  std::mutex admin_mu;
};

std::string sid_hex(const uint8_t id[16]) { return to_hex(id, 16); }

void track_fwd(const std::shared_ptr<Session>& sess, sock_t fd) {
  std::lock_guard<std::mutex> lk(sess->fwd_mu);
  sess->fwds.push_back(fd);
}

void untrack_fwd(const std::shared_ptr<Session>& sess, sock_t fd) {
  std::lock_guard<std::mutex> lk(sess->fwd_mu);
  sess->fwds.erase(std::remove(sess->fwds.begin(), sess->fwds.end(), fd), sess->fwds.end());
}

void shutdown_fwds(Session& sess) {
  std::lock_guard<std::mutex> lk(sess.fwd_mu);
  for (sock_t fd : sess.fwds) shutdown_both(fd);
}

void pipe_public(ServerState& st, std::shared_ptr<Session> sess, Socket pub, uint16_t port) {
  if (!sess->alive.load()) return;
  if (sess->conns.load() >= st.max_conns) {
    log_line("reject %s: too many connections", sess->client_id.c_str());
    return;
  }
  sess->conns++;
  OpenMsg om;
  random_bytes(om.conn_id, 16);
  om.remote_port = port;
  om.peer = peer_string(pub.get());
  auto pend = std::make_shared<Pending>();
  pend->client_id = sess->client_id;
  pend->pub = std::move(pub);
  std::string cid = sid_hex(om.conn_id);
  {
    std::lock_guard<std::mutex> lk(st.mu);
    st.pending[cid] = pend;
  }
  auto payload = encode_open(om);
  if (!sess->chan.send_ctrl(CtrlType::Open, payload.data(), payload.size())) {
    sess->alive = false;
    std::lock_guard<std::mutex> lk(st.mu);
    st.pending.erase(cid);
    sess->conns--;
    return;
  }
  log_line("open %s port %u from %s", sess->client_id.c_str(), port, om.peer.c_str());
  {
    std::unique_lock<std::mutex> lk(pend->mu);
    if (!pend->cv.wait_for(lk, std::chrono::seconds(20), [&] { return pend->ready || pend->aborted || g_stop.load(); })) {
      pend->aborted = true;
    }
  }
  Socket local;
  {
    std::lock_guard<std::mutex> lk(st.mu);
    st.pending.erase(cid);
  }
  {
    std::lock_guard<std::mutex> lk(pend->mu);
    if (!pend->ready) {
      sess->conns--;
      return;
    }
    local = std::move(pend->data);
  }
  pend->cv.notify_all();
  track_fwd(sess, pend->pub.get());
  track_fwd(sess, local.get());
  splice_sockets(pend->pub.get(), local.get());
  untrack_fwd(sess, pend->pub.get());
  untrack_fwd(sess, local.get());
  sess->conns--;
}

void accept_loop(ServerState& st, std::shared_ptr<Tunnel> tun) {
  while (!g_stop.load() && !tun->stop.load() && tun->listener.valid()) {
    Socket pub = tcp_accept(tun->listener.get());
    if (!pub.valid()) {
      if (g_stop.load() || tun->stop.load()) break;
      continue;
    }
    if (g_stop.load() || tun->stop.load()) break;
    std::shared_ptr<Session> sess;
    std::vector<Cidr> extra;
    {
      std::lock_guard<std::mutex> lk(tun->mu);
      sess = tun->sess;
    }
    if (!sess || !sess->alive) {
      continue;
    }
    {
      std::lock_guard<std::mutex> lk(st.mu);
      auto it = st.clients.find(tun->client_id);
      if (it != st.clients.end()) extra = it->second.allowed;
    }
    std::vector<Cidr> allow = st.cfg.allowed;
    allow.insert(allow.end(), extra.begin(), extra.end());
    // If global list is empty, extra empty => allow all. If either is set, match union.
    if (!st.cfg.allowed.empty() || !extra.empty()) {
      if (!cidr_match(allow, pub.get())) {
        log_line("denied %s on port %u", peer_string(pub.get()).c_str(), tun->port);
        continue;
      }
    }
    std::thread([&, sess, sock = std::move(pub), port = tun->port]() mutable {
      pipe_public(st, sess, std::move(sock), port);
    }).detach();
  }
}

bool ensure_tunnel(ServerState& st, const ClientRecord& rec, std::shared_ptr<Session> sess, std::string& err) {
  std::shared_ptr<Tunnel> tun;
  {
    std::lock_guard<std::mutex> lk(st.mu);
    auto it = st.tunnels.find(rec.remote_port);
    if (it != st.tunnels.end()) {
      if (it->second->client_id != rec.id) {
        err = "port in use";
        return false;
      }
      tun = it->second;
      std::shared_ptr<Session> old;
      {
        std::lock_guard<std::mutex> tlk(tun->mu);
        old = tun->sess;
        tun->sess = sess;
      }
      if (old && old != sess) {
        old->alive = false;
        if (old->ctrl.valid()) shutdown_both(old->ctrl.get());
      }
      return true;
    }
  }
  Socket ln = tcp_listen("0.0.0.0", rec.remote_port);
  if (!ln.valid()) {
    err = "bind " + std::to_string(rec.remote_port) + " failed: " + last_net_error();
    return false;
  }
  tun = std::make_shared<Tunnel>();
  tun->port = rec.remote_port;
  tun->client_id = rec.id;
  tun->listener = std::move(ln);
  tun->sess = sess;
  {
    std::lock_guard<std::mutex> lk(st.mu);
    st.tunnels[rec.remote_port] = tun;
  }
  tun->th = std::thread(accept_loop, std::ref(st), tun);
  log_line("tunnel %s listening on 0.0.0.0:%u", rec.id.c_str(), rec.remote_port);
  return true;
}

void handle_control(ServerState& st, Socket sock) {
  set_timeouts(sock.get(), 30000, 30000);
  MsgType t;
  std::vector<uint8_t> payload;
  if (!read_raw_msg(sock.get(), t, payload)) return;

  if (t == MsgType::Data) {
    DataBind d;
    if (!decode_data_bind(payload, d)) return;
    std::shared_ptr<Session> sess;
    {
      std::lock_guard<std::mutex> lk(st.mu);
      auto it = st.sessions.find(sid_hex(d.session));
      if (it != st.sessions.end()) sess = it->second;
    }
    if (!sess || !verify_data_bind(d, sess->token)) return;
    std::shared_ptr<Pending> pend;
    {
      std::lock_guard<std::mutex> lk(st.mu);
      auto it = st.pending.find(sid_hex(d.conn_id));
      if (it != st.pending.end()) pend = it->second;
    }
    if (!pend) return;
    {
      std::lock_guard<std::mutex> lk(pend->mu);
      if (pend->aborted || pend->ready) return;
      pend->data = std::move(sock);
      pend->ready = true;
    }
    pend->cv.notify_all();
    // keep this thread until splice owner takes the socket; wait until pending erased or aborted
    std::unique_lock<std::mutex> lk(pend->mu);
    pend->cv.wait_for(lk, std::chrono::seconds(30), [&] { return pend->aborted || !pend->data.valid(); });
    return;
  }

  if (t != MsgType::Auth) return;
  AuthReq req;
  if (!decode_auth(payload, req)) {
    const char* e = "bad auth";
    write_raw_msg(sock.get(), MsgType::AuthErr, (const uint8_t*)e, strlen(e));
    return;
  }
  ClientRecord rec;
  bool known = false;
  {
    std::lock_guard<std::mutex> lk(st.mu);
    auto it = st.clients.find(req.client_id);
    if (it != st.clients.end()) {
      rec = it->second;
      known = true;
    }
  }
  if (!known) {
    const char* e = "unknown client";
    write_raw_msg(sock.get(), MsgType::AuthErr, (const uint8_t*)e, strlen(e));
    return;
  }
  if (req.remote_port != rec.remote_port) {
    const char* e = "port not allowed";
    write_raw_msg(sock.get(), MsgType::AuthErr, (const uint8_t*)e, strlen(e));
    return;
  }
  if (req.remote_port < st.cfg.min_port || req.remote_port > st.cfg.max_port) {
    const char* e = "port out of range";
    write_raw_msg(sock.get(), MsgType::AuthErr, (const uint8_t*)e, strlen(e));
    return;
  }
  std::string err;
  int64_t now = (int64_t)time(nullptr);
  if (!verify_auth(req, rec.token, now, err) || !st.nonces.check(to_hex(req.nonce, 16), now)) {
    const char* e = "auth failed";
    write_raw_msg(sock.get(), MsgType::AuthErr, (const uint8_t*)e, strlen(e));
    log_line("auth failed for %s: %s", req.client_id.c_str(), err.c_str());
    return;
  }

  auto sess = std::make_shared<Session>();
  sess->client_id = rec.id;
  sess->token = rec.token;
  random_bytes(sess->session_id, 16);
  AuthOk ok;
  memcpy(ok.session, sess->session_id, 16);
  sign_auth_ok(ok, rec.token, req.nonce);
  auto okp = encode_auth_ok(ok);
  if (!write_raw_msg(sock.get(), MsgType::AuthOk, okp.data(), okp.size())) return;

  SessionKeys keys;
  derive_keys(rec.token, req.nonce, sess->session_id, keys);
  sess->ctrl = std::move(sock);
  sess->chan.setup(sess->ctrl.get(), keys.s2c, keys.c2s);
  set_timeouts(sess->ctrl.get(), 0, 45000);

  if (!ensure_tunnel(st, rec, sess, err)) {
    log_line("tunnel failed: %s", err.c_str());
    return;
  }
  {
    std::lock_guard<std::mutex> lk(st.mu);
    st.sessions[sid_hex(sess->session_id)] = sess;
  }
  log_line("client %s online, public port %u", rec.id.c_str(), rec.remote_port);

  while (!g_stop.load() && sess->alive) {
    CtrlType ct;
    std::vector<uint8_t> pl;
    if (!sess->chan.recv_ctrl(ct, pl)) break;
    if (ct == CtrlType::Ping) {
      sess->chan.send_ctrl(CtrlType::Pong, nullptr, 0);
    }
  }
  sess->alive = false;
  {
    std::lock_guard<std::mutex> lk(st.mu);
    st.sessions.erase(sid_hex(sess->session_id));
    auto tit = st.tunnels.find(rec.remote_port);
    if (tit != st.tunnels.end()) {
      std::lock_guard<std::mutex> tlk(tit->second->mu);
      if (tit->second->sess == sess) tit->second->sess.reset();
    }
  }
  log_line("client %s offline", rec.id.c_str());
}

bool client_online(ServerState& st, const std::string& id) {
  for (auto& kv : st.sessions) {
    if (kv.second->client_id == id && kv.second->alive.load()) return true;
  }
  return false;
}

bool persist_server(ServerState& st, std::string& err) {
  ServerConfig cfg;
  {
    std::lock_guard<std::mutex> lk(st.mu);
    cfg = st.cfg;
    cfg.clients.clear();
    for (auto& kv : st.clients) cfg.clients.push_back(kv.second);
  }
  return save_server_config(cfg, err);
}

void drop_client(ServerState& st, const std::string& id) {
  std::shared_ptr<Tunnel> tun;
  std::vector<std::shared_ptr<Session>> sessions;
  std::vector<std::shared_ptr<Pending>> pending;
  {
    std::lock_guard<std::mutex> lk(st.mu);
    st.clients.erase(id);
    for (auto it = st.tunnels.begin(); it != st.tunnels.end();) {
      if (it->second->client_id == id) {
        tun = it->second;
        it = st.tunnels.erase(it);
      } else {
        ++it;
      }
    }
    for (auto it = st.sessions.begin(); it != st.sessions.end();) {
      if (it->second->client_id == id) {
        sessions.push_back(it->second);
        it = st.sessions.erase(it);
      } else {
        ++it;
      }
    }
    for (auto it = st.pending.begin(); it != st.pending.end();) {
      if (it->second->client_id == id) {
        pending.push_back(it->second);
        it = st.pending.erase(it);
      } else {
        ++it;
      }
    }
    if (tun) {
      std::lock_guard<std::mutex> tlk(tun->mu);
      if (tun->sess) {
        sessions.push_back(tun->sess);
        tun->sess.reset();
      }
    }
  }
  for (auto& sess : sessions) {
    sess->alive = false;
    shutdown_fwds(*sess);
    if (sess->ctrl.valid()) shutdown_both(sess->ctrl.get());
  }
  for (auto& pend : pending) {
    std::lock_guard<std::mutex> lk(pend->mu);
    pend->aborted = true;
    if (pend->pub.valid()) shutdown_both(pend->pub.get());
    if (pend->data.valid()) shutdown_both(pend->data.get());
    pend->cv.notify_all();
  }
  if (tun) {
    tun->stop = true;
    if (tun->listener.valid()) poke_listener(tun->listener.get());
    if (tun->th.joinable()) tun->th.join();
    tun->listener.close();
  }
}

std::string server_admin(ServerState& st, const std::string& line) {
  std::lock_guard<std::mutex> admin(st.admin_mu);
  std::istringstream in(line);
  std::string cmd;
  in >> cmd;
  if (cmd == "ADD") {
    std::string id, ports;
    if (!(in >> id >> ports)) return "ERR missing arguments\n";
    uint16_t port = 0;
    if (!parse_u16(ports, port)) return "ERR invalid port\n";
    if (!valid_name(id)) return "ERR invalid id\n";
    std::string token;
    {
      std::lock_guard<std::mutex> lk(st.mu);
      if (port < st.cfg.min_port || port > st.cfg.max_port) return "ERR port out of range\n";
      if (st.clients.count(id)) return "ERR id exists\n";
      for (auto& kv : st.clients) {
        if (kv.second.remote_port == port) return "ERR port in use\n";
      }
      ClientRecord rec;
      rec.id = id;
      rec.token = random_hex(32);
      rec.remote_port = port;
      token = rec.token;
      st.clients[id] = std::move(rec);
    }
    std::string err;
    if (!persist_server(st, err)) return "ERR " + err + " token=" + token + "\n";
    log_line("added %s port %u", id.c_str(), port);
    return "OK " + token + "\n";
  }
  if (cmd == "REMOVE") {
    std::string id;
    if (!(in >> id) || !valid_name(id)) return "ERR invalid id\n";
    {
      std::lock_guard<std::mutex> lk(st.mu);
      if (!st.clients.count(id)) return "ERR unknown id\n";
    }
    drop_client(st, id);
    std::string err;
    if (!persist_server(st, err)) return "ERR " + err + "\n";
    log_line("removed %s", id.c_str());
    return "OK\n";
  }
  if (cmd == "LIST") {
    std::ostringstream out;
    out << "OK";
    std::lock_guard<std::mutex> lk(st.mu);
    for (auto& kv : st.clients) {
      out << " " << kv.first << " " << kv.second.remote_port << " " << (client_online(st, kv.first) ? "online" : "offline");
    }
    out << "\n";
    return out.str();
  }
  if (cmd == "TOKEN") {
    std::string id;
    if (!(in >> id) || !valid_name(id)) return "ERR invalid id\n";
    std::lock_guard<std::mutex> lk(st.mu);
    auto it = st.clients.find(id);
    if (it == st.clients.end()) return "ERR unknown id\n";
    return "OK " + it->second.token + "\n";
  }
  return "ERR not a server command\n";
}

}  // namespace

int run_server(const ServerConfig& cfg) {
  ServerState st;
  st.cfg = cfg;
  st.max_conns = cfg.max_conns;
  for (auto& c : cfg.clients) st.clients[c.id] = c;
  Socket ln = tcp_listen(cfg.listen_host, cfg.listen_port);
  if (!ln.valid()) {
    log_line("cannot listen %s:%u: %s", cfg.listen_host.c_str(), cfg.listen_port, last_net_error().c_str());
    return 1;
  }
  log_line("control listening on %s:%u", cfg.listen_host.c_str(), cfg.listen_port);
  ControlGate gate;
  std::thread control([&st, &gate] {
    serve_control([&st](const std::string& line) { return server_admin(st, line); }, gate);
  });
  if (!gate.wait_ok()) {
    control.join();
    return 1;
  }
  std::thread waiter([&] {
    while (!g_stop.load()) std::this_thread::sleep_for(std::chrono::milliseconds(200));
    if (ln.valid()) poke_listener(ln.get());
  });
  while (!g_stop.load()) {
    Socket c = tcp_accept(ln.get());
    if (!c.valid()) {
      if (g_stop.load()) break;
      continue;
    }
    if (g_stop.load()) break;
    std::thread([&st, s = std::move(c)]() mutable { handle_control(st, std::move(s)); }).detach();
  }
  waiter.join();
  ln.close();
  std::vector<std::shared_ptr<Tunnel>> tunnels;
  {
    std::lock_guard<std::mutex> lk(st.mu);
    for (auto& kv : st.tunnels) tunnels.push_back(kv.second);
  }
  for (auto& tun : tunnels) {
    tun->stop = true;
    if (tun->listener.valid()) poke_listener(tun->listener.get());
    if (tun->th.joinable()) tun->th.join();
    tun->listener.close();
  }
  control.join();
  return 0;
}
