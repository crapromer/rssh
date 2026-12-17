#include "roles.h"

#include "control.h"
#include "crypto.h"
#include "proto.h"

#include <chrono>
#include <condition_variable>
#include <cstring>
#include <ctime>
#include <memory>
#include <sstream>
#include <thread>

namespace {

struct ClientRuntime {
  std::mutex mu;
  std::condition_variable cv;
  std::mutex admin_mu;
  ClientConfig cfg;
  uint64_t epoch = 1;
  sock_t ctrl = INVALID_SOCKET;
};

bool ready(const ClientConfig& cfg) { return !cfg.server_host.empty() && !cfg.token.empty(); }

std::string client_admin(ClientRuntime& rt, const std::string& line) {
  std::lock_guard<std::mutex> admin(rt.admin_mu);
  std::istringstream in(line);
  std::string cmd;
  in >> cmd;
  if (cmd != "CONFIG") return "ERR not a client command\n";
  std::string host, ports, id, token, rports;
  if (!(in >> host >> ports >> id >> token >> rports)) return "ERR missing arguments\n";
  uint16_t server_port = 0, public_port = 0;
  if (!parse_u16(ports, server_port) || !parse_u16(rports, public_port)) return "ERR invalid port\n";
  if (!valid_name(id) || host.empty()) return "ERR invalid id\n";
  sock_t fd = INVALID_SOCKET;
  ClientConfig copy;
  {
    std::lock_guard<std::mutex> lk(rt.mu);
    rt.cfg.server_host = host;
    rt.cfg.server_port = server_port;
    rt.cfg.id = id;
    rt.cfg.token = token;
    rt.cfg.remote_port = public_port;
    rt.cfg.local_host = "127.0.0.1";
    rt.cfg.local_port = 22;
    rt.epoch++;
    fd = rt.ctrl;
    copy = rt.cfg;
    rt.cv.notify_all();
  }
  if (fd != INVALID_SOCKET) shutdown_both(fd);
  std::string err;
  if (!save_client_config(copy, err)) return "ERR " + err + "\n";
  log_line("config %s -> %s:%u public :%u", id.c_str(), host.c_str(), server_port, public_port);
  return "OK\n";
}

}  // namespace

int run_client(const ClientConfig& initial) {
  auto rt = std::make_shared<ClientRuntime>();
  rt->cfg = initial;
  ControlGate gate;
  std::thread control([rt, &gate] {
    serve_control([rt](const std::string& line) { return client_admin(*rt, line); }, gate);
  });
  if (!gate.wait_ok()) {
    control.join();
    return 1;
  }
  if (!ready(rt->cfg)) log_line("waiting for config");
  int backoff = initial.reconnect_ms > 0 ? initial.reconnect_ms : 1000;
  uint64_t seen = 0;
  while (!g_stop.load()) {
    ClientConfig cfg;
    uint64_t epoch = 0;
    {
      std::unique_lock<std::mutex> lk(rt->mu);
      rt->cv.wait_for(lk, std::chrono::milliseconds(200), [&] { return g_stop.load() || ready(rt->cfg); });
      if (g_stop.load()) break;
      if (!ready(rt->cfg)) continue;
      cfg = rt->cfg;
      epoch = rt->epoch;
    }
    if (epoch != seen) {
      backoff = cfg.reconnect_ms > 0 ? cfg.reconnect_ms : 1000;
      seen = epoch;
    }
    log_line("connecting %s:%u ...", cfg.server_host.c_str(), cfg.server_port);
    Socket ctrl = tcp_connect(cfg.server_host, cfg.server_port, 15000);
    if (!ctrl.valid()) {
      log_line("dial failed: %s", last_net_error().c_str());
    } else {
      {
        std::lock_guard<std::mutex> lk(rt->mu);
        if (rt->epoch != epoch || g_stop.load()) continue;
        rt->ctrl = ctrl.get();
      }
      set_timeouts(ctrl.get(), 30000, 30000);
      AuthReq req;
      req.client_id = cfg.id;
      req.ts = (uint64_t)time(nullptr);
      random_bytes(req.nonce, 16);
      req.remote_port = cfg.remote_port;
      sign_auth(req, cfg.token);
      auto ap = encode_auth(req);
      bool session_done = false;
      if (!write_raw_msg(ctrl.get(), MsgType::Auth, ap.data(), ap.size())) {
        log_line("send auth failed");
      } else {
        MsgType t;
        std::vector<uint8_t> payload;
        if (!read_raw_msg(ctrl.get(), t, payload)) {
          log_line("read auth reply failed");
        } else if (t == MsgType::AuthErr) {
          log_line("server rejected: %.*s", (int)payload.size(), payload.data());
        } else if (t != MsgType::AuthOk) {
          log_line("unexpected reply");
        } else {
          AuthOk ok;
          if (!decode_auth_ok(payload, ok) || !verify_auth_ok(ok, cfg.token, req.nonce)) {
            log_line("invalid server auth-ok (token mismatch or MITM?)");
          } else {
            SessionKeys keys;
            derive_keys(cfg.token, req.nonce, ok.session, keys);
            SecureChan chan;
            chan.setup(ctrl.get(), keys.c2s, keys.s2c);
            set_timeouts(ctrl.get(), 0, 45000);
            std::atomic<bool> sess_dead{false};
            log_line("online: %s -> public :%u -> %s:%u", cfg.id.c_str(), cfg.remote_port, cfg.local_host.c_str(),
                     cfg.local_port);
            backoff = cfg.reconnect_ms > 0 ? cfg.reconnect_ms : 1000;
            std::thread ping([&] {
              while (!g_stop.load() && !sess_dead.load()) {
                for (int i = 0; i < 15 && !g_stop.load() && !sess_dead.load(); i++)
                  std::this_thread::sleep_for(std::chrono::seconds(1));
                if (sess_dead.load() || g_stop.load()) break;
                if (!chan.send_ctrl(CtrlType::Ping, nullptr, 0)) {
                  sess_dead = true;
                  shutdown_both(ctrl.get());
                  break;
                }
              }
            });
            while (!g_stop.load() && !sess_dead.load()) {
              CtrlType ct;
              std::vector<uint8_t> pl;
              if (!chan.recv_ctrl(ct, pl)) break;
              if (ct == CtrlType::Pong) continue;
              if (ct != CtrlType::Open) continue;
              OpenMsg om;
              if (!decode_open(pl, om)) continue;
              std::thread([cfg, om, session = std::vector<uint8_t>(ok.session, ok.session + 16)]() {
                Socket data = tcp_connect(cfg.server_host, cfg.server_port, 15000);
                if (!data.valid()) {
                  log_line("data dial failed");
                  return;
                }
                DataBind db;
                memcpy(db.session, session.data(), 16);
                memcpy(db.conn_id, om.conn_id, 16);
                sign_data_bind(db, cfg.token);
                auto p = encode_data_bind(db);
                if (!write_raw_msg(data.get(), MsgType::Data, p.data(), p.size())) return;
                Socket local = tcp_connect(cfg.local_host, cfg.local_port, 8000);
                if (!local.valid()) {
                  log_line("local %s:%u failed: %s", cfg.local_host.c_str(), cfg.local_port, last_net_error().c_str());
                  return;
                }
                log_line("forward %s -> %s:%u", om.peer.c_str(), cfg.local_host.c_str(), cfg.local_port);
                splice_sockets(data.get(), local.get());
              }).detach();
            }
            sess_dead = true;
            shutdown_both(ctrl.get());
            ping.join();
            log_line("disconnected");
            session_done = true;
          }
        }
      }
      {
        std::lock_guard<std::mutex> lk(rt->mu);
        if (rt->ctrl == ctrl.get()) rt->ctrl = INVALID_SOCKET;
      }
      (void)session_done;
    }
    if (g_stop.load()) break;
    {
      std::unique_lock<std::mutex> lk(rt->mu);
      if (rt->epoch != epoch) continue;
      log_line("retry in %d ms", backoff);
      rt->cv.wait_for(lk, std::chrono::milliseconds(backoff), [&] { return g_stop.load() || rt->epoch != epoch; });
      if (rt->epoch != epoch) continue;
    }
    if (backoff < 30000) {
      backoff *= 2;
      if (backoff > 30000) backoff = 30000;
    }
  }
  control.join();
  return 0;
}
