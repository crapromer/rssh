#include "config.h"
#include "crypto.h"
#include "net.h"
#include "roles.h"
#include "service.h"

#include <cerrno>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <direct.h>
#else
#include <sys/stat.h>
#endif

static void usage() {
  fprintf(stderr,
          "rssh - reverse SSH tunnel (no extra dependencies)\n\n"
          "Usage:\n"
          "  rssh init-server [--out DIR] [--public-host IP] [--listen HOST:PORT]\n"
          "                   [--id NAME] [--remote-port N] [--local HOST:PORT]\n"
          "  rssh token\n"
          "  rssh selftest\n"
          "  rssh server --config FILE\n"
          "  rssh client --config FILE\n"
          "  rssh client --server IP:7443 --id NAME --token TOKEN --remote-port 2222 --local 127.0.0.1:22\n"
          "  rssh service install|uninstall|start|stop|restart|status --role server|client --config FILE\n\n"
          "Examples:\n"
          "  rssh init-server --out /etc/rssh --public-host 1.2.3.4 --id home --remote-port 2222\n"
          "  rssh service install --role server --config /etc/rssh/server.conf\n"
          "  rssh service install --role client --config client.conf\n"
          "  ssh user@1.2.3.4 -p 2222\n");
}

static std::string arg_val(const std::vector<std::string>& a, const std::string& key, const std::string& def = {}) {
  for (size_t i = 0; i + 1 < a.size(); i++) {
    if (a[i] == key) return a[i + 1];
  }
  return def;
}
static bool has_flag(const std::vector<std::string>& a, const std::string& key) {
  for (auto& x : a)
    if (x == key) return true;
  return false;
}

static bool mkdir_p(const std::string& dir) {
#ifdef _WIN32
  return _mkdir(dir.c_str()) == 0 || errno == EEXIST;
#else
  return mkdir(dir.c_str(), 0755) == 0 || errno == EEXIST;
#endif
}

static int cmd_init(const std::vector<std::string>& a) {
  std::string out = arg_val(a, "--out", "deploy");
  std::string host = arg_val(a, "--public-host");
  std::string listen = arg_val(a, "--listen", "0.0.0.0:7443");
  std::string id = arg_val(a, "--id", arg_val(a, "--client-id", "home"));
  std::string rps = arg_val(a, "--remote-port", "2222");
  std::string local = arg_val(a, "--local", "127.0.0.1:22");
  if (host.empty()) {
    fprintf(stderr, "--public-host is required (your VPS IP or DNS)\n");
    return 2;
  }
  if (!mkdir_p(out)) {
    fprintf(stderr, "cannot create %s\n", out.c_str());
    return 1;
  }
  ServerConfig sc;
  if (!parse_hostport(listen, sc.listen_host, sc.listen_port)) {
    fprintf(stderr, "invalid --listen\n");
    return 2;
  }
  ClientRecord rec;
  rec.id = id;
  rec.token = random_hex(32);
  rec.remote_port = (uint16_t)atoi(rps.c_str());
  sc.clients.push_back(rec);
  ClientConfig cc;
  cc.server_host = host;
  cc.server_port = sc.listen_port;
  cc.id = id;
  cc.token = rec.token;
  cc.remote_port = rec.remote_port;
  if (!parse_hostport(local, cc.local_host, cc.local_port)) {
    fprintf(stderr, "invalid --local\n");
    return 2;
  }
  std::string sp = out + "/server.conf";
  std::string cp = out + "/client.conf";
  if (!write_text_file(sp, make_server_conf(sc)) || !write_text_file(cp, make_client_conf(cc))) {
    fprintf(stderr, "write failed\n");
    return 1;
  }
#ifndef _WIN32
  chmod(sp.c_str(), 0600);
  chmod(cp.c_str(), 0600);
#endif
  printf("wrote %s\n", sp.c_str());
  printf("wrote %s  (copy this to the home PC)\n", cp.c_str());
  printf("\nOn VPS:\n  rssh server --config %s\n  rssh service install --role server --config %s\n", sp.c_str(),
         sp.c_str());
  printf("Open firewall: %u/tcp (control) and %u/tcp (ssh tunnel)\n", sc.listen_port, rec.remote_port);
  printf("\nOn home PC:\n  rssh client --config client.conf\n  rssh service install --role client --config client.conf\n");
  printf("\nThen: ssh YOUR_USER@%s -p %u\n", host.c_str(), rec.remote_port);
  return 0;
}

static int cmd_server(const std::vector<std::string>& a) {
  std::string cfgp = arg_val(a, "--config");
  if (cfgp.empty()) {
    fprintf(stderr, "--config is required\n");
    return 2;
  }
  if (has_flag(a, "--service")) return run_windows_service("server", abs_path(cfgp));
  ServerConfig cfg;
  std::string err;
  if (!load_server_config(cfgp, cfg, err)) {
    fprintf(stderr, "%s\n", err.c_str());
    return 1;
  }
  return run_server(cfg);
}

static int cmd_client(const std::vector<std::string>& a) {
  std::string cfgp = arg_val(a, "--config");
  if (has_flag(a, "--service")) {
    if (cfgp.empty()) {
      fprintf(stderr, "--config is required\n");
      return 2;
    }
    return run_windows_service("client", abs_path(cfgp));
  }
  ClientConfig cfg;
  std::string err;
  if (!cfgp.empty()) {
    if (!load_client_config(cfgp, cfg, err)) {
      fprintf(stderr, "%s\n", err.c_str());
      return 1;
    }
  }
  if (has_flag(a, "--server")) {
    if (!parse_hostport(arg_val(a, "--server"), cfg.server_host, cfg.server_port)) {
      fprintf(stderr, "invalid --server\n");
      return 2;
    }
  }
  if (has_flag(a, "--id")) cfg.id = arg_val(a, "--id");
  if (has_flag(a, "--token")) cfg.token = arg_val(a, "--token");
  if (has_flag(a, "--remote-port")) cfg.remote_port = (uint16_t)atoi(arg_val(a, "--remote-port").c_str());
  if (has_flag(a, "--local")) {
    if (!parse_hostport(arg_val(a, "--local"), cfg.local_host, cfg.local_port)) {
      fprintf(stderr, "invalid --local\n");
      return 2;
    }
  }
  if (cfg.server_host.empty() || cfg.token.empty()) {
    fprintf(stderr, "need --config or --server and --token\n");
    return 2;
  }
  return run_client(cfg);
}

static int cmd_service(const std::vector<std::string>& a) {
  if (a.empty()) {
    fprintf(stderr, "usage: rssh service install|uninstall|start|stop|restart|status --role server|client --config FILE\n");
    return 2;
  }
  std::string action = a[0];
  std::string role = arg_val(a, "--role");
  std::string cfgp = arg_val(a, "--config");
  if (role != "server" && role != "client") {
    fprintf(stderr, "--role must be server or client\n");
    return 2;
  }
  if (cfgp.empty()) {
    fprintf(stderr, "--config is required\n");
    return 2;
  }
  return service_control(action, role, cfgp);
}

int main(int argc, char** argv) {
  NetInit net;
  install_signal_handlers();
  if (argc < 2) {
    usage();
    return 2;
  }
  std::string cmd = argv[1];
  std::vector<std::string> args;
  for (int i = 2; i < argc; i++) args.emplace_back(argv[i]);
  try {
    if (cmd == "help" || cmd == "-h" || cmd == "--help") {
      usage();
      return 0;
    }
    if (cmd == "token") {
      printf("%s\n", random_hex(32).c_str());
      return 0;
    }
    if (cmd == "selftest") {
      if (!crypto_selftest()) {
        fprintf(stderr, "selftest failed\n");
        return 1;
      }
      printf("ok\n");
      return 0;
    }
    if (cmd == "init-server") return cmd_init(args);
    if (cmd == "server") return cmd_server(args);
    if (cmd == "client") return cmd_client(args);
    if (cmd == "service") return cmd_service(args);
    usage();
    return 2;
  } catch (const std::exception& e) {
    fprintf(stderr, "%s\n", e.what());
    return 1;
  }
}
