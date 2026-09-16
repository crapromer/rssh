#include "proto.h"

#include "crypto.h"

#include <cstdlib>
#include <cstring>

static const char kMagic[4] = {'R', 'S', 'S', 'H'};
static const uint8_t kVersion = 1;
static const size_t kMaxPayload = 16 * 1024;

bool read_raw_msg(sock_t fd, MsgType& type, std::vector<uint8_t>& payload) {
  uint8_t hdr[8];
  if (!recv_all(fd, hdr, 8)) return false;
  if (memcmp(hdr, kMagic, 4) != 0) return false;
  if (hdr[4] != kVersion) return false;
  type = (MsgType)hdr[5];
  uint16_t n = rd_u16be(hdr + 6);
  if (n > kMaxPayload) return false;
  payload.resize(n);
  if (n && !recv_all(fd, payload.data(), n)) return false;
  return true;
}

bool write_raw_msg(sock_t fd, MsgType type, const uint8_t* payload, size_t n) {
  if (n > kMaxPayload) return false;
  uint8_t hdr[8];
  memcpy(hdr, kMagic, 4);
  hdr[4] = kVersion;
  hdr[5] = (uint8_t)type;
  wr_u16be(hdr + 6, (uint16_t)n);
  if (!send_all(fd, hdr, 8)) return false;
  if (n && !send_all(fd, payload, n)) return false;
  return true;
}

std::vector<uint8_t> encode_auth(const AuthReq& a) {
  if (a.client_id.size() > 64) return {};
  std::vector<uint8_t> p(1 + a.client_id.size() + 8 + 16 + 2 + 32);
  p[0] = (uint8_t)a.client_id.size();
  memcpy(p.data() + 1, a.client_id.data(), a.client_id.size());
  size_t o = 1 + a.client_id.size();
  wr_u64be(p.data() + o, a.ts);
  o += 8;
  memcpy(p.data() + o, a.nonce, 16);
  o += 16;
  wr_u16be(p.data() + o, a.remote_port);
  o += 2;
  memcpy(p.data() + o, a.mac, 32);
  return p;
}

bool decode_auth(const std::vector<uint8_t>& p, AuthReq& a) {
  if (p.size() < 1 + 8 + 16 + 2 + 32) return false;
  size_t idl = p[0];
  if (p.size() != 1 + idl + 8 + 16 + 2 + 32) return false;
  a.client_id.assign((const char*)p.data() + 1, idl);
  size_t o = 1 + idl;
  a.ts = rd_u64be(p.data() + o);
  o += 8;
  memcpy(a.nonce, p.data() + o, 16);
  o += 16;
  a.remote_port = rd_u16be(p.data() + o);
  o += 2;
  memcpy(a.mac, p.data() + o, 32);
  return true;
}

std::vector<uint8_t> encode_auth_ok(const AuthOk& a) {
  std::vector<uint8_t> p(48);
  memcpy(p.data(), a.session, 16);
  memcpy(p.data() + 16, a.mac, 32);
  return p;
}
bool decode_auth_ok(const std::vector<uint8_t>& p, AuthOk& a) {
  if (p.size() != 48) return false;
  memcpy(a.session, p.data(), 16);
  memcpy(a.mac, p.data() + 16, 32);
  return true;
}

std::vector<uint8_t> encode_data_bind(const DataBind& d) {
  std::vector<uint8_t> p(64);
  memcpy(p.data(), d.session, 16);
  memcpy(p.data() + 16, d.conn_id, 16);
  memcpy(p.data() + 32, d.mac, 32);
  return p;
}
bool decode_data_bind(const std::vector<uint8_t>& p, DataBind& d) {
  if (p.size() != 64) return false;
  memcpy(d.session, p.data(), 16);
  memcpy(d.conn_id, p.data() + 16, 16);
  memcpy(d.mac, p.data() + 32, 32);
  return true;
}

std::string canonical_auth(const AuthReq& a) {
  return std::to_string(kVersion) + "\n" + a.client_id + "\n" + std::to_string(a.ts) + "\n" + to_hex(a.nonce, 16) +
         "\n" + std::to_string(a.remote_port);
}

void sign_auth(AuthReq& a, const std::string& token) {
  auto c = canonical_auth(a);
  hmac_sha256((const uint8_t*)token.data(), token.size(), (const uint8_t*)c.data(), c.size(), a.mac);
}

bool verify_auth(const AuthReq& a, const std::string& token, int64_t now, std::string& err) {
  if (a.client_id.empty() || a.client_id.size() > 64) {
    err = "bad client id";
    return false;
  }
  if (llabs((long long)a.ts - (long long)now) > 90) {
    err = "timestamp out of range";
    return false;
  }
  AuthReq tmp = a;
  sign_auth(tmp, token);
  if (!hmac_equal(tmp.mac, a.mac, 32)) {
    err = "authentication failed";
    return false;
  }
  return true;
}

static void mac_ok(const std::string& token, const uint8_t nonce[16], const uint8_t session[16], uint8_t out[32]) {
  uint8_t msg[4 + 16 + 16];
  memcpy(msg, "AOK1", 4);
  memcpy(msg + 4, nonce, 16);
  memcpy(msg + 20, session, 16);
  hmac_sha256((const uint8_t*)token.data(), token.size(), msg, sizeof(msg), out);
}

void sign_auth_ok(AuthOk& a, const std::string& token, const uint8_t nonce[16]) {
  mac_ok(token, nonce, a.session, a.mac);
}
bool verify_auth_ok(const AuthOk& a, const std::string& token, const uint8_t nonce[16]) {
  uint8_t want[32];
  mac_ok(token, nonce, a.session, want);
  return hmac_equal(want, a.mac, 32);
}

void sign_data_bind(DataBind& d, const std::string& token) {
  uint8_t msg[4 + 32];
  memcpy(msg, "DAT1", 4);
  memcpy(msg + 4, d.session, 16);
  memcpy(msg + 20, d.conn_id, 16);
  hmac_sha256((const uint8_t*)token.data(), token.size(), msg, sizeof(msg), d.mac);
}
bool verify_data_bind(const DataBind& d, const std::string& token) {
  DataBind t = d;
  sign_data_bind(t, token);
  return hmac_equal(t.mac, d.mac, 32);
}

void derive_keys(const std::string& token, const uint8_t nonce[16], const uint8_t session[16], SessionKeys& keys) {
  uint8_t ikm[32];
  hmac_sha256((const uint8_t*)token.data(), token.size(), nonce, 16, ikm);
  uint8_t info[32];
  memcpy(info, "rssh-keys-v1", 12);
  memcpy(info + 12, session, 16);
  uint8_t out[64];
  hkdf_sha256(ikm, 32, session, 16, info, 28, out, 64);
  memcpy(keys.c2s, out, 32);
  memcpy(keys.s2c, out + 32, 32);
}

void SecureChan::setup(sock_t fd, const uint8_t send_key[32], const uint8_t recv_key[32]) {
  fd_ = fd;
  memcpy(send_key_, send_key, 32);
  memcpy(recv_key_, recv_key, 32);
  send_ctr_ = 0;
  recv_ctr_ = 0;
}

static void ctr_nonce(uint64_t ctr, uint8_t nonce[12]) {
  memset(nonce, 0, 4);
  wr_u64be(nonce + 4, ctr);
}

bool SecureChan::send_ctrl(CtrlType t, const uint8_t* payload, size_t n) {
  std::lock_guard<std::mutex> lk(send_mu_);
  if (n + 1 > kMaxPayload) return false;
  std::vector<uint8_t> pt(1 + n);
  pt[0] = (uint8_t)t;
  if (n) memcpy(pt.data() + 1, payload, n);
  std::vector<uint8_t> ct(pt.size() + 16);
  uint8_t nonce[12];
  ctr_nonce(send_ctr_, nonce);
  if (!aead_encrypt(send_key_, nonce, pt.data(), pt.size(), ct.data())) return false;
  uint8_t hdr[4 + 12];
  wr_u32be(hdr, (uint32_t)ct.size());
  memcpy(hdr + 4, nonce, 12);
  if (!send_all(fd_, hdr, sizeof(hdr))) return false;
  if (!send_all(fd_, ct.data(), ct.size())) return false;
  send_ctr_++;
  return true;
}

bool SecureChan::recv_ctrl(CtrlType& t, std::vector<uint8_t>& payload) {
  uint8_t hdr[4 + 12];
  if (!recv_all(fd_, hdr, sizeof(hdr))) return false;
  uint32_t n = rd_u32be(hdr);
  if (n < 16 || n > kMaxPayload + 16) return false;
  std::vector<uint8_t> ct(n);
  if (!recv_all(fd_, ct.data(), n)) return false;
  uint8_t nonce[12];
  memcpy(nonce, hdr + 4, 12);
  uint8_t expect[12];
  ctr_nonce(recv_ctr_, expect);
  if (!hmac_equal(nonce, expect, 12)) return false;
  std::vector<uint8_t> pt(n - 16);
  if (!aead_decrypt(recv_key_, nonce, ct.data(), ct.size(), pt.data())) return false;
  if (pt.empty()) return false;
  t = (CtrlType)pt[0];
  payload.assign(pt.begin() + 1, pt.end());
  recv_ctr_++;
  return true;
}

std::vector<uint8_t> encode_open(const OpenMsg& m) {
  std::vector<uint8_t> p(16 + 2 + 1 + m.peer.size());
  memcpy(p.data(), m.conn_id, 16);
  wr_u16be(p.data() + 16, m.remote_port);
  p[18] = (uint8_t)m.peer.size();
  memcpy(p.data() + 19, m.peer.data(), m.peer.size());
  return p;
}
bool decode_open(const std::vector<uint8_t>& p, OpenMsg& m) {
  if (p.size() < 19) return false;
  memcpy(m.conn_id, p.data(), 16);
  m.remote_port = rd_u16be(p.data() + 16);
  size_t n = p[18];
  if (p.size() != 19 + n) return false;
  m.peer.assign((const char*)p.data() + 19, n);
  return true;
}
