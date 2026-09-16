#include "roles.h"

#include "crypto.h"
#include "proto.h"

#include <chrono>
#include <cstring>
#include <ctime>
#include <thread>

int run_client(const ClientConfig& cfg) {
  int backoff = cfg.reconnect_ms > 0 ? cfg.reconnect_ms : 1000;
  while (!g_stop.load()) {
    log_line("connecting %s:%u ...", cfg.server_host.c_str(), cfg.server_port);
    Socket ctrl = tcp_connect(cfg.server_host, cfg.server_port, 15000);
    if (!ctrl.valid()) {
      log_line("dial failed: %s", last_net_error().c_str());
    } else {
      set_timeouts(ctrl.get(), 30000, 30000);
      AuthReq req;
      req.client_id = cfg.id;
      req.ts = (uint64_t)time(nullptr);
      random_bytes(req.nonce, 16);
      req.remote_port = cfg.remote_port;
      sign_auth(req, cfg.token);
      auto ap = encode_auth(req);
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
          }
        }
      }
    }
    if (g_stop.load()) break;
    log_line("retry in %d ms", backoff);
    for (int i = 0; i < backoff / 100 && !g_stop.load(); i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    if (backoff < 30000) {
      backoff *= 2;
      if (backoff > 30000) backoff = 30000;
    }
  }
  return 0;
}
