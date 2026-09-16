#pragma once

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <windows.h>
#include <bcrypt.h>
using sock_t = SOCKET;
inline void close_sock(sock_t s) {
  if (s != INVALID_SOCKET) closesocket(s);
}
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <netdb.h>
using sock_t = int;
static const sock_t INVALID_SOCKET = -1;
inline void close_sock(sock_t s) {
  if (s >= 0) close(s);
}
#endif

#include <cstdint>
#include <string>

inline void wr_u16be(uint8_t* p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v >> 8);
  p[1] = static_cast<uint8_t>(v);
}
inline void wr_u32be(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v >> 24);
  p[1] = static_cast<uint8_t>(v >> 16);
  p[2] = static_cast<uint8_t>(v >> 8);
  p[3] = static_cast<uint8_t>(v);
}
inline void wr_u64be(uint8_t* p, uint64_t v) {
  wr_u32be(p, static_cast<uint32_t>(v >> 32));
  wr_u32be(p + 4, static_cast<uint32_t>(v));
}
inline uint16_t rd_u16be(const uint8_t* p) {
  return static_cast<uint16_t>((p[0] << 8) | p[1]);
}
inline uint32_t rd_u32be(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | p[3];
}
inline uint64_t rd_u64be(const uint8_t* p) {
  return (static_cast<uint64_t>(rd_u32be(p)) << 32) | rd_u32be(p + 4);
}

std::string now_string();
void log_line(const char* fmt, ...);
std::string last_net_error();
void set_thread_name(const char* name);
