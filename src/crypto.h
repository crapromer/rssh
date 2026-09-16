#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

void sha256(const uint8_t* data, size_t len, uint8_t out[32]);
void hmac_sha256(const uint8_t* key, size_t key_len, const uint8_t* data, size_t data_len, uint8_t out[32]);
void hkdf_sha256(const uint8_t* ikm, size_t ikm_len, const uint8_t* salt, size_t salt_len, const uint8_t* info,
                 size_t info_len, uint8_t* out, size_t out_len);

bool aead_encrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* pt, size_t pt_len, uint8_t* ct_and_tag);
bool aead_decrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* ct_and_tag, size_t ct_and_tag_len,
                  uint8_t* pt);

void random_bytes(uint8_t* out, size_t n);
std::string random_hex(size_t nbytes);
std::string to_hex(const uint8_t* p, size_t n);
bool from_hex(const std::string& s, std::vector<uint8_t>& out);
bool hmac_equal(const uint8_t* a, const uint8_t* b, size_t n);
bool crypto_selftest();
