#include "config.h"

#include <cstdlib>
#include <fstream>
#include <sstream>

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
  if (cfg.clients.empty()) {
    err = "no client= lines";
    return false;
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
  if (cfg.server_host.empty() || cfg.token.empty()) {
    err = "server and token are required";
    return false;
  }
  return true;
}

bool write_text_file(const std::string& path, const std::string& content) {
  std::ofstream out(path, std::ios::binary);
  if (!out) return false;
  out << content;
  return (bool)out;
}

std::string make_server_conf(const ServerConfig& cfg) {
  std::ostringstream o;
  o << "# rssh server\n";
  o << "listen=" << cfg.listen_host << ":" << cfg.listen_port << "\n";
  o << "min_port=" << cfg.min_port << "\n";
  o << "max_port=" << cfg.max_port << "\n";
  o << "max_conns=" << cfg.max_conns << "\n";
  o << "# allowed_cidrs=0.0.0.0/0\n";
  o << "# client=id token remote_port [allowed_cidr...]\n";
  for (auto& c : cfg.clients) {
    o << "client=" << c.id << " " << c.token << " " << c.remote_port << "\n";
  }
  return o.str();
}

std::string make_client_conf(const ClientConfig& cfg) {
  std::ostringstream o;
  o << "# rssh client — copy this file to the home machine\n";
  o << "server=" << cfg.server_host << ":" << cfg.server_port << "\n";
  o << "id=" << cfg.id << "\n";
  o << "token=" << cfg.token << "\n";
  o << "remote_port=" << cfg.remote_port << "\n";
  o << "local=" << cfg.local_host << ":" << cfg.local_port << "\n";
  o << "reconnect_ms=" << cfg.reconnect_ms << "\n";
  return o.str();
}
