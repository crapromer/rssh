#pragma once

#include "platform.h"

#include <atomic>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

struct NetInit {
  NetInit();
  ~NetInit();
};

class Socket {
 public:
  Socket() = default;
  explicit Socket(sock_t fd) : fd_(fd) {}
  Socket(const Socket&) = delete;
  Socket& operator=(const Socket&) = delete;
  Socket(Socket&& o) noexcept : fd_(o.fd_) { o.fd_ = INVALID_SOCKET; }
  Socket& operator=(Socket&& o) noexcept {
    if (this != &o) {
      close();
      fd_ = o.fd_;
      o.fd_ = INVALID_SOCKET;
    }
    return *this;
  }
  ~Socket() { close(); }

  void close();
  bool valid() const;
  sock_t get() const { return fd_; }
  sock_t release() {
    sock_t t = fd_;
    fd_ = INVALID_SOCKET;
    return t;
  }

 private:
  sock_t fd_ = INVALID_SOCKET;
};

bool parse_hostport(const std::string& s, std::string& host, uint16_t& port);
std::string peer_string(sock_t fd);
bool set_timeouts(sock_t fd, int send_ms, int recv_ms);
bool set_keepalive(sock_t fd);
Socket tcp_listen(const std::string& host, uint16_t port);
Socket tcp_accept(sock_t listen_fd);
Socket tcp_connect(const std::string& host, uint16_t port, int timeout_ms);
bool send_all(sock_t fd, const void* data, size_t n);
bool recv_all(sock_t fd, void* data, size_t n);
void splice_sockets(sock_t a, sock_t b);
void shutdown_both(sock_t fd);
void poke_listener(sock_t fd);

struct Cidr {
  uint32_t net = 0;
  uint32_t mask = 0;
};
bool parse_cidr(const std::string& s, Cidr& out);
bool cidr_match(const std::vector<Cidr>& list, sock_t fd);

extern std::atomic<bool> g_stop;
void request_stop();
void install_signal_handlers();
std::string exe_path();
std::string abs_path(const std::string& p);
