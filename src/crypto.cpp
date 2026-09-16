#include "crypto.h"

#include "platform.h"

#include <cstring>
#include <stdexcept>

#ifdef _WIN32
#else
#include <fcntl.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#endif

static uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
static uint32_t load32_be(const uint8_t* p) {
  return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static void store32_be(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}
static uint32_t load32_le(const uint8_t* p) {
  return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void store32_le(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}
static void store64_le(uint8_t* p, uint64_t v) {
  store32_le(p, (uint32_t)v);
  store32_le(p + 4, (uint32_t)(v >> 32));
}

void sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
  static const uint32_t K[64] = {
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
  uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  uint8_t block[64];
  size_t n = len;
  const uint8_t* p = data;
  uint64_t bitlen = (uint64_t)len * 8;
  auto process = [&](const uint8_t* b) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = load32_be(b + i * 4);
    for (int i = 16; i < 64; i++) {
      uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b0 = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
      uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t t1 = hh + S1 + ch + K[i] + w[i];
      uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      uint32_t maj = (a & b0) ^ (a & c) ^ (b0 & c);
      uint32_t t2 = S0 + maj;
      hh = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b0;
      b0 = a;
      a = t1 + t2;
    }
    h[0] += a;
    h[1] += b0;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
  };
  while (n >= 64) {
    process(p);
    p += 64;
    n -= 64;
  }
  memcpy(block, p, n);
  block[n] = 0x80;
  if (n + 1 + 8 <= 64) {
    memset(block + n + 1, 0, 64 - n - 1 - 8);
    store32_be(block + 56, (uint32_t)(bitlen >> 32));
    store32_be(block + 60, (uint32_t)bitlen);
    process(block);
  } else {
    memset(block + n + 1, 0, 64 - n - 1);
    process(block);
    memset(block, 0, 56);
    store32_be(block + 56, (uint32_t)(bitlen >> 32));
    store32_be(block + 60, (uint32_t)bitlen);
    process(block);
  }
  for (int i = 0; i < 8; i++) store32_be(out + i * 4, h[i]);
}

void hmac_sha256(const uint8_t* key, size_t key_len, const uint8_t* data, size_t data_len, uint8_t out[32]) {
  uint8_t kpad[64];
  memset(kpad, 0, 64);
  if (key_len > 64) {
    sha256(key, key_len, kpad);
  } else {
    memcpy(kpad, key, key_len);
  }
  uint8_t ipad[64], opad[64];
  for (int i = 0; i < 64; i++) {
    ipad[i] = kpad[i] ^ 0x36;
    opad[i] = kpad[i] ^ 0x5c;
  }
  std::vector<uint8_t> inner(64 + data_len);
  memcpy(inner.data(), ipad, 64);
  if (data_len) memcpy(inner.data() + 64, data, data_len);
  uint8_t ih[32];
  sha256(inner.data(), inner.size(), ih);
  uint8_t outer[64 + 32];
  memcpy(outer, opad, 64);
  memcpy(outer + 64, ih, 32);
  sha256(outer, sizeof(outer), out);
}

void hkdf_sha256(const uint8_t* ikm, size_t ikm_len, const uint8_t* salt, size_t salt_len, const uint8_t* info,
                 size_t info_len, uint8_t* out, size_t out_len) {
  uint8_t zeros[32] = {};
  const uint8_t* s = salt_len ? salt : zeros;
  size_t sl = salt_len ? salt_len : 32;
  uint8_t prk[32];
  hmac_sha256(s, sl, ikm, ikm_len, prk);
  uint8_t t[32];
  size_t tlen = 0;
  size_t produced = 0;
  uint8_t counter = 1;
  while (produced < out_len) {
    std::vector<uint8_t> msg;
    msg.insert(msg.end(), t, t + tlen);
    if (info && info_len) msg.insert(msg.end(), info, info + info_len);
    msg.push_back(counter);
    hmac_sha256(prk, 32, msg.data(), msg.size(), t);
    tlen = 32;
    size_t take = out_len - produced;
    if (take > 32) take = 32;
    memcpy(out + produced, t, take);
    produced += take;
    counter++;
  }
}

static void chacha20_qr(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
  a += b;
  d ^= a;
  d = rotl32(d, 16);
  c += d;
  b ^= c;
  b = rotl32(b, 12);
  a += b;
  d ^= a;
  d = rotl32(d, 8);
  c += d;
  b ^= c;
  b = rotl32(b, 7);
}

static void chacha20_block(const uint32_t input[16], uint8_t output[64]) {
  uint32_t x[16];
  memcpy(x, input, sizeof(x));
  for (int i = 0; i < 10; i++) {
    chacha20_qr(x[0], x[4], x[8], x[12]);
    chacha20_qr(x[1], x[5], x[9], x[13]);
    chacha20_qr(x[2], x[6], x[10], x[14]);
    chacha20_qr(x[3], x[7], x[11], x[15]);
    chacha20_qr(x[0], x[5], x[10], x[15]);
    chacha20_qr(x[1], x[6], x[11], x[12]);
    chacha20_qr(x[2], x[7], x[8], x[13]);
    chacha20_qr(x[3], x[4], x[9], x[14]);
  }
  for (int i = 0; i < 16; i++) store32_le(output + 4 * i, x[i] + input[i]);
}

static void chacha20_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, const uint8_t* in,
                         uint8_t* out, size_t len) {
  uint32_t state[16];
  state[0] = 0x61707865;
  state[1] = 0x3320646e;
  state[2] = 0x79622d32;
  state[3] = 0x6b206574;
  for (int i = 0; i < 8; i++) state[4 + i] = load32_le(key + 4 * i);
  state[12] = counter;
  state[13] = load32_le(nonce);
  state[14] = load32_le(nonce + 4);
  state[15] = load32_le(nonce + 8);
  uint8_t block[64];
  size_t off = 0;
  while (off < len) {
    chacha20_block(state, block);
    state[12]++;
    size_t n = len - off;
    if (n > 64) n = 64;
    for (size_t i = 0; i < n; i++) out[off + i] = in[off + i] ^ block[i];
    off += n;
  }
}

struct Poly1305 {
  uint32_t r[5]{}, h[5]{}, pad[4]{};
  void init(const uint8_t key[32]) {
    uint32_t t0 = load32_le(key);
    uint32_t t1 = load32_le(key + 4);
    uint32_t t2 = load32_le(key + 8);
    uint32_t t3 = load32_le(key + 12);
    r[0] = t0 & 0x3ffffff;
    r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
    r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
    r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
    r[4] = (t3 >> 8) & 0x00fffff;
    pad[0] = load32_le(key + 16);
    pad[1] = load32_le(key + 20);
    pad[2] = load32_le(key + 24);
    pad[3] = load32_le(key + 28);
    memset(h, 0, sizeof(h));
  }
  void blocks(const uint8_t* m, size_t bytes, uint32_t hibit) {
    const uint32_t r0 = r[0], r1 = r[1], r2 = r[2], r3 = r[3], r4 = r[4];
    const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];
    while (bytes >= 16) {
      uint32_t t0 = load32_le(m);
      uint32_t t1 = load32_le(m + 4);
      uint32_t t2 = load32_le(m + 8);
      uint32_t t3 = load32_le(m + 12);
      h0 += t0 & 0x3ffffff;
      h1 += ((t0 >> 26) | (t1 << 6)) & 0x3ffffff;
      h2 += ((t1 >> 20) | (t2 << 12)) & 0x3ffffff;
      h3 += ((t2 >> 14) | (t3 << 18)) & 0x3ffffff;
      h4 += (t3 >> 8) | hibit;
      uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
      uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
      uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
      uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
      uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;
      uint32_t c = (uint32_t)(d0 >> 26);
      h0 = (uint32_t)d0 & 0x3ffffff;
      d1 += c;
      c = (uint32_t)(d1 >> 26);
      h1 = (uint32_t)d1 & 0x3ffffff;
      d2 += c;
      c = (uint32_t)(d2 >> 26);
      h2 = (uint32_t)d2 & 0x3ffffff;
      d3 += c;
      c = (uint32_t)(d3 >> 26);
      h3 = (uint32_t)d3 & 0x3ffffff;
      d4 += c;
      c = (uint32_t)(d4 >> 26);
      h4 = (uint32_t)d4 & 0x3ffffff;
      h0 += c * 5;
      c = h0 >> 26;
      h0 &= 0x3ffffff;
      h1 += c;
      m += 16;
      bytes -= 16;
    }
    h[0] = h0;
    h[1] = h1;
    h[2] = h2;
    h[3] = h3;
    h[4] = h4;
  }
  void update(const uint8_t* m, size_t n) {
    uint8_t buf[16];
    while (n >= 16) {
      blocks(m, 16, 1u << 24);
      m += 16;
      n -= 16;
    }
    if (n) {
      memcpy(buf, m, n);
      buf[n] = 1;
      memset(buf + n + 1, 0, 16 - n - 1);
      blocks(buf, 16, 0);
    }
  }
  void finish(uint8_t tag[16]) {
    uint32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];
    uint32_t c = h1 >> 26;
    h1 &= 0x3ffffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ffffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ffffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ffffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ffffff;
    h1 += c;
    uint32_t g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= 0x3ffffff;
    uint32_t g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x3ffffff;
    uint32_t g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x3ffffff;
    uint32_t g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x3ffffff;
    uint32_t g4 = h4 + c - (1u << 26);
    uint32_t mask = (g4 >> 31) - 1;
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;
    uint64_t f0 = ((h0) | (h1 << 26)) + (uint64_t)pad[0];
    uint64_t f1 = ((h1 >> 6) | (h2 << 20)) + (uint64_t)pad[1];
    uint64_t f2 = ((h2 >> 12) | (h3 << 14)) + (uint64_t)pad[2];
    uint64_t f3 = ((h3 >> 18) | (h4 << 8)) + (uint64_t)pad[3];
    store32_le(tag, (uint32_t)f0);
    f1 += f0 >> 32;
    store32_le(tag + 4, (uint32_t)f1);
    f2 += f1 >> 32;
    store32_le(tag + 8, (uint32_t)f2);
    f3 += f2 >> 32;
    store32_le(tag + 12, (uint32_t)f3);
  }
};

static void poly_padded(Poly1305& p, const uint8_t* m, size_t n) {
  while (n >= 16) {
    p.blocks(m, 16, 1u << 24);
    m += 16;
    n -= 16;
  }
  if (n) {
    uint8_t buf[16] = {};
    memcpy(buf, m, n);
    p.blocks(buf, 16, 1u << 24);
  }
}

static void poly1305_aead(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad, size_t aad_len,
                          const uint8_t* ct, size_t ct_len, uint8_t tag[16]) {
  uint8_t zeros[64] = {};
  uint8_t otk[64];
  chacha20_xor(key, nonce, 0, zeros, otk, 64);
  Poly1305 p;
  p.init(otk);
  poly_padded(p, aad, aad_len);
  poly_padded(p, ct, ct_len);
  uint8_t lens[16] = {};
  store64_le(lens, aad_len);
  store64_le(lens + 8, ct_len);
  p.blocks(lens, 16, 1u << 24);
  p.finish(tag);
}

bool aead_encrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* pt, size_t pt_len, uint8_t* ct_and_tag) {
  chacha20_xor(key, nonce, 1, pt, ct_and_tag, pt_len);
  poly1305_aead(key, nonce, nullptr, 0, ct_and_tag, pt_len, ct_and_tag + pt_len);
  return true;
}

bool aead_decrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* ct_and_tag, size_t ct_and_tag_len,
                  uint8_t* pt) {
  if (ct_and_tag_len < 16) return false;
  size_t ct_len = ct_and_tag_len - 16;
  uint8_t tag[16];
  poly1305_aead(key, nonce, nullptr, 0, ct_and_tag, ct_len, tag);
  if (!hmac_equal(tag, ct_and_tag + ct_len, 16)) return false;
  chacha20_xor(key, nonce, 1, ct_and_tag, pt, ct_len);
  return true;
}

bool hmac_equal(const uint8_t* a, const uint8_t* b, size_t n) {
  uint8_t d = 0;
  for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
  return d == 0;
}

void random_bytes(uint8_t* out, size_t n) {
#ifdef _WIN32
  NTSTATUS st = BCryptGenRandom(nullptr, out, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if (st != 0) throw std::runtime_error("BCryptGenRandom failed");
#else
  size_t off = 0;
#if defined(__linux__)
  while (off < n) {
    ssize_t r = getrandom(out + off, n - off, 0);
    if (r < 0) break;
    off += (size_t)r;
  }
  if (off == n) return;
#endif
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd < 0) throw std::runtime_error("open /dev/urandom failed");
  while (off < n) {
    ssize_t r = read(fd, out + off, n - off);
    if (r <= 0) {
      close(fd);
      throw std::runtime_error("read /dev/urandom failed");
    }
    off += (size_t)r;
  }
  close(fd);
#endif
}

std::string to_hex(const uint8_t* p, size_t n) {
  static const char* hexd = "0123456789abcdef";
  std::string s;
  s.resize(n * 2);
  for (size_t i = 0; i < n; i++) {
    s[2 * i] = hexd[p[i] >> 4];
    s[2 * i + 1] = hexd[p[i] & 0xf];
  }
  return s;
}

bool from_hex(const std::string& s, std::vector<uint8_t>& out) {
  if (s.size() % 2) return false;
  out.resize(s.size() / 2);
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  for (size_t i = 0; i < out.size(); i++) {
    int hi = nib(s[2 * i]), lo = nib(s[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return true;
}

std::string random_hex(size_t nbytes) {
  std::vector<uint8_t> b(nbytes);
  random_bytes(b.data(), nbytes);
  return to_hex(b.data(), nbytes);
}

static bool hex_eq(const uint8_t* got, const char* expect_hex) {
  std::vector<uint8_t> exp;
  if (!from_hex(expect_hex, exp)) return false;
  return exp.size() == 32 && hmac_equal(got, exp.data(), 32);
}

bool crypto_selftest() {
  uint8_t h[32];
  sha256((const uint8_t*)"abc", 3, h);
  if (!hex_eq(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) return false;
  std::vector<uint8_t> k, n;
  if (!from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", k)) return false;
  if (!from_hex("070000004041424344454647", n)) return false;
  const char* plaintext =
      "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be "
      "it.";
  std::vector<uint8_t> ct(strlen(plaintext) + 16);
  aead_encrypt(k.data(), n.data(), (const uint8_t*)plaintext, strlen(plaintext), ct.data());
  std::vector<uint8_t> rec(strlen(plaintext));
  if (!aead_decrypt(k.data(), n.data(), ct.data(), ct.size(), rec.data())) return false;
  if (memcmp(rec.data(), plaintext, strlen(plaintext)) != 0) return false;
  uint8_t mac[32];
  hmac_sha256((const uint8_t*)"key", 3, (const uint8_t*)"The quick brown fox jumps over the lazy dog", 43, mac);
  if (!hex_eq(mac, "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8")) return false;
  return true;
}
