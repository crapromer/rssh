#pragma once

#include "net.h"

#include <cstdint>
#include <string>
#include <vector>

struct ClientRecord {
  std::string id;
  std::string token;
  uint16_t remote_port = 0;
  std::vector<Cidr> allowed;
};

struct ServerConfig {
  std::string listen_host = "0.0.0.0";
  uint16_t listen_port = 7443;
  uint16_t min_port = 2200;
  uint16_t max_port = 2299;
  int max_conns = 32;
  std::vector<Cidr> allowed;
  std::vector<ClientRecord> clients;
};

struct ClientConfig {
  std::string server_host;
  uint16_t server_port = 7443;
  std::string id = "home";
  std::string token;
  uint16_t remote_port = 2222;
  std::string local_host = "127.0.0.1";
  uint16_t local_port = 22;
  int reconnect_ms = 1000;
};

bool load_server_config(const std::string& path, ServerConfig& cfg, std::string& err);
bool load_client_config(const std::string& path, ClientConfig& cfg, std::string& err);
bool write_text_file(const std::string& path, const std::string& content);
std::string make_server_conf(const ServerConfig& cfg);
std::string make_client_conf(const ClientConfig& cfg);

std::string rssh_dir();
std::string role_path();
std::string server_conf_path();
std::string client_conf_path();
bool parse_u16(const std::string& s, uint16_t& out);
bool valid_name(const std::string& id);
bool role_initialized();
bool read_role(std::string& role, std::string& err);
bool ensure_rssh_dir(std::string& err);
bool write_role(const std::string& role, std::string& err);
bool save_server_config(const ServerConfig& cfg, std::string& err);
bool save_client_config(const ClientConfig& cfg, std::string& err);
