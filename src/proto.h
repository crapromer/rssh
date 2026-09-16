#pragma once

#include "net.h"

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

enum class MsgType : uint8_t { Auth = 1, AuthOk = 2, AuthErr = 3, Data = 4 };

struct AuthReq {
  std::string client_id;
  uint64_t ts = 0;
  uint8_t nonce[16] {};
  uint16_t remote_port = 0;
  uint8_t mac[32] {};
};

struct AuthOk {
  uint8_t session[16] {};
  uint8_t mac[32] {};
};

struct DataBind {
  uint8_t session[16] {};
  uint8_t conn_id[16] {};
  uint8_t mac[32] {};
};

enum class CtrlType : uint8_t { Open = 1, Ping = 2, Pong = 3 };

struct OpenMsg {
  uint8_t conn_id[16] {};
  uint16_t remote_port = 0;
  std::string peer;
};

struct SessionKeys {
  uint8_t c2s[32] {};
  uint8_t s2c[32] {};
};

bool read_raw_msg(sock_t fd, MsgType& type, std::vector<uint8_t>& payload);
bool write_raw_msg(sock_t fd, MsgType type, const uint8_t* payload, size_t n);

std::vector<uint8_t> encode_auth(const AuthReq& a);
bool decode_auth(const std::vector<uint8_t>& p, AuthReq& a);
std::vector<uint8_t> encode_auth_ok(const AuthOk& a);
bool decode_auth_ok(const std::vector<uint8_t>& p, AuthOk& a);
std::vector<uint8_t> encode_data_bind(const DataBind& d);
bool decode_data_bind(const std::vector<uint8_t>& p, DataBind& d);

std::string canonical_auth(const AuthReq& a);
void sign_auth(AuthReq& a, const std::string& token);
bool verify_auth(const AuthReq& a, const std::string& token, int64_t now, std::string& err);

void sign_auth_ok(AuthOk& a, const std::string& token, const uint8_t nonce[16]);
bool verify_auth_ok(const AuthOk& a, const std::string& token, const uint8_t nonce[16]);

void sign_data_bind(DataBind& d, const std::string& token);
bool verify_data_bind(const DataBind& d, const std::string& token);

void derive_keys(const std::string& token, const uint8_t nonce[16], const uint8_t session[16], SessionKeys& keys);

class SecureChan {
 public:
  SecureChan() = default;
  void setup(sock_t fd, const uint8_t send_key[32], const uint8_t recv_key[32]);
  bool send_ctrl(CtrlType t, const uint8_t* payload, size_t n);
  bool recv_ctrl(CtrlType& t, std::vector<uint8_t>& payload);

 private:
  sock_t fd_ = INVALID_SOCKET;
  uint8_t send_key_[32] {};
  uint8_t recv_key_[32] {};
  uint64_t send_ctr_ = 0;
  uint64_t recv_ctr_ = 0;
  std::mutex send_mu_;
};

std::vector<uint8_t> encode_open(const OpenMsg& m);
bool decode_open(const std::vector<uint8_t>& p, OpenMsg& m);
