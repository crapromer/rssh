#include "config.h"

#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <sstream>

#ifndef _WIN32
#include <sys/stat.h>
#else
#include <direct.h>
#endif

static std::string trim(const std::string& s) {
  size_t a = 0, b = s.size();
  while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r')) a++;
  while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r')) b--;
  return s.substr(a, b - a);
}

static bool parse_kv_line(const std::string& line, std::string& k, std::string& v) {
  auto s = trim(line);
  if (s.empty() || s[0] == '#' || s[0] == ';') return false;
  auto p = s.find('=');
  if (p == std::string::npos) return false;
  k = trim(s.substr(0, p));
  v = trim(s.substr(p + 1));
  return !k.empty();
}

static std::vector<std::string> split_ws(const std::string& s) {
  std::vector<std::string> out;
  std::istringstream in(s);
  std::string t;
  while (in >> t) out.push_back(t);
  return out;
}

static bool parse_cidrs(const std::string& v, std::vector<Cidr>& out, std::string& err) {
  auto parts = split_ws(v);
  if (parts.size() == 1 && parts[0].find(',') != std::string::npos) {
    parts.clear();
    std::stringstream ss(v);
    std::string t;
    while (std::getline(ss, t, ',')) {
      t = trim(t);
      if (!t.empty()) parts.push_back(t);
    }
  }
  for (auto& p : parts) {
    Cidr c;
    if (!parse_cidr(p, c)) {
      err = "invalid cidr: " + p;
      return false;
    }
    out.push_back(c);
  }
  return true;
}

bool load_server_config(const std::string& path, ServerConfig& cfg, std::string& err) {
  std::ifstream in(path);
  if (!in) {
    err = "cannot open " + path;
    return false;
  }
  std::string line, k, v;
  int n = 0;
  while (std::getline(in, line)) {
    n++;
    if (!parse_kv_line(line, k, v)) continue;
    if (k == "listen") {
      if (!parse_hostport(v, cfg.listen_host, cfg.listen_port)) {
        err = "invalid listen";
        return false;
      }
    } else if (k == "min_port") {
      cfg.min_port = (uint16_t)atoi(v.c_str());
    } else if (k == "max_port") {
      cfg.max_port = (uint16_t)atoi(v.c_str());
    } else if (k == "max_conns") {
      cfg.max_conns = atoi(v.c_str());
    } else if (k == "allowed_cidrs") {
      if (!parse_cidrs(v, cfg.allowed, err)) return false;
    } else if (k == "client") {
      auto p = split_ws(v);
      if (p.size() < 3) {
        err = "client needs: id token remote_port [cidrs...]";
        return false;
      }
      ClientRecord rec;
      rec.id = p[0];
      rec.token = p[1];
      int port = atoi(p[2].c_str());
      if (port <= 0 || port > 65535) {
        err = "invalid remote_port";
        return false;
      }
      rec.remote_port = (uint16_t)port;
      for (size_t i = 3; i < p.size(); i++) {
        Cidr c;
        if (!parse_cidr(p[i], c)) {
          err = "invalid cidr " + p[i];
          return false;
        }
        rec.allowed.push_back(c);
      }
      cfg.clients.push_back(std::move(rec));
    } else {
      err = "unknown key " + k + " at line " + std::to_string(n);
      return false;
    }
  }
  return true;
}

bool load_client_config(const std::string& path, ClientConfig& cfg, std::string& err) {
  std::ifstream in(path);
  if (!in) {
    err = "cannot open " + path;
    return false;
  }
  std::string line, k, v;
  while (std::getline(in, line)) {
    if (!parse_kv_line(line, k, v)) continue;
    if (k == "server") {
      if (!parse_hostport(v, cfg.server_host, cfg.server_port)) {
        err = "invalid server";
        return false;
      }
    } else if (k == "id" || k == "client_id") {
      cfg.id = v;
    } else if (k == "token") {
      cfg.token = v;
    } else if (k == "remote_port") {
      cfg.remote_port = (uint16_t)atoi(v.c_str());
    } else if (k == "local") {
      if (!parse_hostport(v, cfg.local_host, cfg.local_port)) {
        err = "invalid local";
        return false;
      }
    } else if (k == "reconnect_ms") {
      cfg.reconnect_ms = atoi(v.c_str());
    }
  }
  return true;
}

bool write_text_file(const std::string& path, const std::string& content) {
  std::ofstream out(path, std::ios::binary);
  if (!out) return false;
  out << content;
  return (bool)out;
}

static int mask_bits(uint32_t mask) {
  int n = 0;
  while (mask) {
    n += (mask & 1u) ? 1 : 0;
    mask >>= 1;
  }
  return n;
}

static std::string format_cidr(const Cidr& c) {
  uint32_t n = htonl(c.net);
  char buf[INET_ADDRSTRLEN] = {};
  if (!inet_ntop(AF_INET, &n, buf, sizeof(buf))) return "0.0.0.0/0";
  return std::string(buf) + "/" + std::to_string(mask_bits(c.mask));
}

std::string make_server_conf(const ServerConfig& cfg) {
  std::ostringstream o;
  o << "# rssh server\n";
  o << "listen=" << cfg.listen_host << ":" << cfg.listen_port << "\n";
  o << "min_port=" << cfg.min_port << "\n";
  o << "max_port=" << cfg.max_port << "\n";
  o << "max_conns=" << cfg.max_conns << "\n";
  if (cfg.allowed.empty()) {
    o << "# allowed_cidrs=0.0.0.0/0\n";
  } else {
    o << "allowed_cidrs=";
    for (size_t i = 0; i < cfg.allowed.size(); i++) {
      if (i) o << " ";
      o << format_cidr(cfg.allowed[i]);
    }
    o << "\n";
  }
  o << "# client=id token remote_port [allowed_cidr...]\n";
  for (auto& c : cfg.clients) {
    o << "client=" << c.id << " " << c.token << " " << c.remote_port;
    for (auto& a : c.allowed) o << " " << format_cidr(a);
    o << "\n";
  }
  return o.str();
}

std::string make_client_conf(const ClientConfig& cfg) {
  std::ostringstream o;
  o << "# rssh client\n";
  if (!cfg.server_host.empty()) o << "server=" << cfg.server_host << ":" << cfg.server_port << "\n";
  o << "id=" << cfg.id << "\n";
  if (!cfg.token.empty()) o << "token=" << cfg.token << "\n";
  o << "remote_port=" << cfg.remote_port << "\n";
  o << "local=" << cfg.local_host << ":" << cfg.local_port << "\n";
  o << "reconnect_ms=" << cfg.reconnect_ms << "\n";
  return o.str();
}

static void restrict_file(const std::string& path) {
#ifndef _WIN32
  chmod(path.c_str(), 0600);
#else
  (void)path;
#endif
}

std::string rssh_dir() {
  const char* env = std::getenv("RSSH_DIR");
  if (env && env[0]) return env;
#ifdef _WIN32
  return "C:\\rssh";
#else
  return "/etc/rssh";
#endif
}

std::string role_path() { return rssh_dir() + "/role"; }
std::string server_conf_path() { return rssh_dir() + "/server.conf"; }
std::string client_conf_path() { return rssh_dir() + "/client.conf"; }

bool parse_u16(const std::string& s, uint16_t& out) {
  if (s.empty() || s.size() > 5) return false;
  unsigned long v = 0;
  for (unsigned char c : s) {
    if (c < '0' || c > '9') return false;
    v = v * 10 + (c - '0');
    if (v > 65535) return false;
  }
  if (v == 0) return false;
  out = (uint16_t)v;
  return true;
}

bool valid_name(const std::string& id) {
  if (id.empty() || id.size() > 64) return false;
  for (unsigned char c : id) {
    if (!(std::isalnum(c) || c == '-' || c == '_' || c == '.')) return false;
  }
  return true;
}

bool role_initialized() {
  std::ifstream in(role_path());
  return (bool)in;
}

bool read_role(std::string& role, std::string& err) {
  std::ifstream in(role_path());
  if (!in) {
    err = "not initialized";
    return false;
  }
  std::string line;
  std::getline(in, line);
  role = trim(line);
  if (role != "server" && role != "client") {
    err = "invalid role";
    return false;
  }
  return true;
}

bool ensure_rssh_dir(std::string& err) {
  std::string dir = rssh_dir();
#ifdef _WIN32
  if (_mkdir(dir.c_str()) != 0 && errno != EEXIST) {
    err = "cannot create " + dir;
    return false;
  }
#else
  if (mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) {
    err = "cannot create " + dir;
    return false;
  }
  chmod(dir.c_str(), 0700);
#endif
  return true;
}

bool write_role(const std::string& role, std::string& err) {
  if (role != "server" && role != "client") {
    err = "invalid role";
    return false;
  }
  if (!ensure_rssh_dir(err)) return false;
  if (!write_text_file(role_path(), role + "\n")) {
    err = "cannot write " + role_path();
    return false;
  }
  restrict_file(role_path());
  return true;
}

bool save_server_config(const ServerConfig& cfg, std::string& err) {
  if (!ensure_rssh_dir(err)) return false;
  if (!write_text_file(server_conf_path(), make_server_conf(cfg))) {
    err = "cannot write " + server_conf_path();
    return false;
  }
  restrict_file(server_conf_path());
  return true;
}

bool save_client_config(const ClientConfig& cfg, std::string& err) {
  if (!ensure_rssh_dir(err)) return false;
  if (!write_text_file(client_conf_path(), make_client_conf(cfg))) {
    err = "cannot write " + client_conf_path();
    return false;
  }
  restrict_file(client_conf_path());
  return true;
}
