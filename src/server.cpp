#include "roles.h"

#include "crypto.h"
#include "proto.h"

#include <chrono>
#include <condition_variable>
#include <cstring>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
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
};

struct Tunnel {
  uint16_t port = 0;
  std::string client_id;
  Socket listener;
  std::thread th;
  std::shared_ptr<Session> sess;
  std::mutex mu;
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
};

std::string sid_hex(const uint8_t id[16]) { return to_hex(id, 16); }

void pipe_public(ServerState& st, std::shared_ptr<Session> sess, Socket pub, uint16_t port) {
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
  splice_sockets(pend->pub.get(), local.get());
  sess->conns--;
}

void accept_loop(ServerState& st, std::shared_ptr<Tunnel> tun) {
  while (!g_stop.load() && tun->listener.valid()) {
    Socket pub = tcp_accept(tun->listener.get());
    if (!pub.valid()) {
      if (g_stop.load()) break;
      continue;
    }
    std::shared_ptr<Session> sess;
    std::vector<Cidr> extra;
    {
      std::lock_guard<std::mutex> lk(tun->mu);
      sess = tun->sess;
    }
    if (!sess || !sess->alive) {
      continue;
    }
    auto it = st.clients.find(tun->client_id);
    if (it != st.clients.end()) extra = it->second.allowed;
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
  auto it = st.clients.find(req.client_id);
  if (it == st.clients.end()) {
    const char* e = "unknown client";
    write_raw_msg(sock.get(), MsgType::AuthErr, (const uint8_t*)e, strlen(e));
    return;
  }
  auto& rec = it->second;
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
  std::thread waiter([&] {
    while (!g_stop.load()) std::this_thread::sleep_for(std::chrono::milliseconds(200));
    shutdown_both(ln.get());
    ln.close();
  });
  while (!g_stop.load()) {
    Socket c = tcp_accept(ln.get());
    if (!c.valid()) continue;
    std::thread([&st, s = std::move(c)]() mutable { handle_control(st, std::move(s)); }).detach();
  }
  waiter.join();
  {
    std::lock_guard<std::mutex> lk(st.mu);
    for (auto& kv : st.tunnels) {
      kv.second->listener.close();
    }
  }
  for (auto& kv : st.tunnels) {
    if (kv.second->th.joinable()) kv.second->th.join();
  }
  return 0;
}
