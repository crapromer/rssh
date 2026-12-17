#include "config.h"
#include "control.h"
#include "crypto.h"
#include "net.h"
#include "service.h"

#include <cstdio>
#include <sstream>
#include <string>
#include <vector>

static void usage() {
  fprintf(stderr,
          "rssh\n\n"
          "  rssh init server|client\n"
          "  rssh service install|start|stop|restart|status\n"
          "  rssh add --id NAME --public-port PORT\n"
          "  rssh list\n"
          "  rssh remove NAME\n"
          "  rssh token NAME\n"
          "  rssh config --server HOST:PORT --id NAME --token TOKEN --public-port PORT\n");
}

static std::string arg_val(const std::vector<std::string>& a, const std::string& key) {
  for (size_t i = 0; i + 1 < a.size(); i++) {
    if (a[i] == key) return a[i + 1];
  }
  return {};
}

static bool admin_call(const std::string& req, std::string& rest, std::string& err) {
  std::string resp;
  if (!control_call(req, resp, err)) return false;
  while (!resp.empty() && (resp.back() == '\n' || resp.back() == '\r')) resp.pop_back();
  if (resp == "OK") {
    rest.clear();
    return true;
  }
  if (resp.rfind("OK ", 0) == 0) {
    rest = resp.substr(3);
    return true;
  }
  if (resp.rfind("ERR ", 0) == 0) {
    err = resp.substr(4);
    return false;
  }
  if (resp == "ERR") {
    err = "failed";
    return false;
  }
  err = "bad control response";
  return false;
}

static int cmd_init(const std::string& role) {
  if (role != "server" && role != "client") {
    fprintf(stderr, "usage: rssh init server|client\n");
    return 2;
  }
  if (role_initialized()) {
    fprintf(stderr, "already initialized\n");
    return 1;
  }
  std::string err;
  if (!write_role(role, err)) {
    fprintf(stderr, "%s\n", err.c_str());
    return 1;
  }
  bool saved = false;
  if (role == "server") {
    ServerConfig cfg;
    saved = save_server_config(cfg, err);
  } else {
    ClientConfig cfg;
    saved = save_client_config(cfg, err);
  }
  if (!saved) {
    std::remove(role_path().c_str());
    fprintf(stderr, "%s\n", err.c_str());
    return 1;
  }
  printf("initialized %s\n", role.c_str());
  return 0;
}

static int cmd_add(const std::vector<std::string>& a) {
  std::string id = arg_val(a, "--id");
  std::string port = arg_val(a, "--public-port");
  if (id.empty() || port.empty()) {
    fprintf(stderr, "usage: rssh add --id NAME --public-port PORT\n");
    return 2;
  }
  std::string rest, err;
  if (!admin_call("ADD " + id + " " + port, rest, err)) {
    fprintf(stderr, "%s\n", err.c_str());
    return 1;
  }
  printf("id=%s\npublic-port=%s\ntoken=%s\n", id.c_str(), port.c_str(), rest.c_str());
  return 0;
}

static int cmd_list() {
  std::string rest, err;
  if (!admin_call("LIST", rest, err)) {
    fprintf(stderr, "%s\n", err.c_str());
    return 1;
  }
  std::istringstream in(rest);
  std::string id, port, state;
  while (in >> id >> port >> state) printf("%s %s %s\n", id.c_str(), port.c_str(), state.c_str());
  return 0;
}

static int cmd_remove(const std::string& id) {
  if (id.empty()) {
    fprintf(stderr, "usage: rssh remove NAME\n");
    return 2;
  }
  std::string rest, err;
  if (!admin_call("REMOVE " + id, rest, err)) {
    fprintf(stderr, "%s\n", err.c_str());
    return 1;
  }
  return 0;
}

static int cmd_token(const std::string& id) {
  if (id.empty()) {
    fprintf(stderr, "usage: rssh token NAME\n");
    return 2;
  }
  std::string rest, err;
  if (!admin_call("TOKEN " + id, rest, err)) {
    fprintf(stderr, "%s\n", err.c_str());
    return 1;
  }
  printf("%s\n", rest.c_str());
  return 0;
}

static int cmd_config(const std::vector<std::string>& a) {
  std::string server = arg_val(a, "--server");
  std::string id = arg_val(a, "--id");
  std::string token = arg_val(a, "--token");
  std::string port = arg_val(a, "--public-port");
  if (server.empty() || id.empty() || token.empty() || port.empty()) {
    fprintf(stderr, "usage: rssh config --server HOST:PORT --id NAME --token TOKEN --public-port PORT\n");
    return 2;
  }
  std::string host;
  uint16_t server_port = 0;
  if (!parse_hostport(server, host, server_port)) {
    fprintf(stderr, "invalid --server\n");
    return 2;
  }
  std::string rest, err;
  std::string req = "CONFIG " + host + " " + std::to_string(server_port) + " " + id + " " + token + " " + port;
  if (!admin_call(req, rest, err)) {
    fprintf(stderr, "%s\n", err.c_str());
    return 1;
  }
  return 0;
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
    if (cmd == "selftest") {
      if (!crypto_selftest()) {
        fprintf(stderr, "selftest failed\n");
        return 1;
      }
      printf("ok\n");
      return 0;
    }
    if (cmd == "init") {
      if (args.size() != 1) {
        usage();
        return 2;
      }
      return cmd_init(args[0]);
    }
    if (cmd == "service") {
      if (args.size() != 1) {
        usage();
        return 2;
      }
      return service_control(args[0]);
    }
    if (cmd == "add") return cmd_add(args);
    if (cmd == "list") return cmd_list();
    if (cmd == "remove") {
      if (args.size() != 1) {
        usage();
        return 2;
      }
      return cmd_remove(args[0]);
    }
    if (cmd == "token") {
      if (args.size() != 1) {
        usage();
        return 2;
      }
      return cmd_token(args[0]);
    }
    if (cmd == "config") return cmd_config(args);
    if (cmd == "run") return run_configured();
    usage();
    return 2;
  } catch (const std::exception& e) {
    fprintf(stderr, "%s\n", e.what());
    return 1;
  }
}
