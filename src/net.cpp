#include "net.h"

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <thread>

#ifndef _WIN32
#include <signal.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <limits.h>
#endif

std::atomic<bool> g_stop{false};
static std::mutex g_log_mu;

std::string now_string() {
  time_t t = time(nullptr);
  struct tm tmv {};
#ifdef _WIN32
  localtime_s(&tmv, &t);
#else
  localtime_r(&t, &tmv);
#endif
  char buf[32];
  strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmv);
  return buf;
}

void log_line(const char* fmt, ...) {
  char msg[1024];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(msg, sizeof(msg), fmt, ap);
  va_end(ap);
  std::lock_guard<std::mutex> lk(g_log_mu);
  fprintf(stderr, "%s rssh %s\n", now_string().c_str(), msg);
  fflush(stderr);
}

std::string last_net_error() {
#ifdef _WIN32
  int e = WSAGetLastError();
  char buf[256];
  FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, e, 0, buf, sizeof(buf), nullptr);
  return std::string(buf);
#else
  return std::strerror(errno);
#endif
}

void set_thread_name(const char*) {}

#ifdef _WIN32
NetInit::NetInit() {
  WSADATA w;
  WSAStartup(MAKEWORD(2, 2), &w);
}
NetInit::~NetInit() { WSACleanup(); }
#else
NetInit::NetInit() {}
NetInit::~NetInit() {}
#endif

void Socket::close() {
  if (fd_ != INVALID_SOCKET) {
    close_sock(fd_);
    fd_ = INVALID_SOCKET;
  }
}
bool Socket::valid() const { return fd_ != INVALID_SOCKET; }

bool parse_hostport(const std::string& s, std::string& host, uint16_t& port) {
  auto pos = s.rfind(':');
  if (pos == std::string::npos || pos == 0 || pos + 1 >= s.size()) return false;
  host = s.substr(0, pos);
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
  int p = atoi(s.c_str() + pos + 1);
  if (p <= 0 || p > 65535) return false;
  port = (uint16_t)p;
  return true;
}

std::string peer_string(sock_t fd) {
  sockaddr_storage ss {};
  socklen_t sl = sizeof(ss);
  if (getpeername(fd, (sockaddr*)&ss, &sl) != 0) return "?";
  char ip[128];
  uint16_t port = 0;
  if (ss.ss_family == AF_INET) {
    auto* in = (sockaddr_in*)&ss;
    inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip));
    port = ntohs(in->sin_port);
  } else if (ss.ss_family == AF_INET6) {
    auto* in = (sockaddr_in6*)&ss;
    inet_ntop(AF_INET6, &in->sin6_addr, ip, sizeof(ip));
    port = ntohs(in->sin6_port);
  } else {
    return "?";
  }
  return std::string(ip) + ":" + std::to_string(port);
}

bool set_timeouts(sock_t fd, int send_ms, int recv_ms) {
#ifdef _WIN32
  if (send_ms > 0) {
    DWORD s = (DWORD)send_ms;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char*)&s, sizeof(s));
  }
  if (recv_ms > 0) {
    DWORD r = (DWORD)recv_ms;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char*)&r, sizeof(r));
  }
#else
  if (send_ms > 0) {
    timeval s{send_ms / 1000, (send_ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &s, sizeof(s));
  }
  if (recv_ms > 0) {
    timeval r{recv_ms / 1000, (recv_ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &r, sizeof(r));
  }
#endif
  return true;
}

bool set_keepalive(sock_t fd) {
  int on = 1;
  setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, (const char*)&on, sizeof(on));
#ifdef _WIN32
  tcp_keepalive ka{1, 30000, 5000};
  DWORD br = 0;
  WSAIoctl(fd, SIO_KEEPALIVE_VALS, &ka, sizeof(ka), nullptr, 0, &br, nullptr, nullptr);
#elif defined(TCP_KEEPIDLE)
  int idle = 30, intv = 5, cnt = 5;
  setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
  setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intv, sizeof(intv));
  setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
#endif
  return true;
}

static Socket tcp_socket() {
  sock_t fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (fd == INVALID_SOCKET) return Socket();
  int on = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char*)&on, sizeof(on));
  return Socket(fd);
}

Socket tcp_listen(const std::string& host, uint16_t port) {
  Socket s = tcp_socket();
  if (!s.valid()) return s;
  sockaddr_in a {};
  a.sin_family = AF_INET;
  a.sin_port = htons(port);
  if (host.empty() || host == "0.0.0.0") {
    a.sin_addr.s_addr = INADDR_ANY;
  } else if (inet_pton(AF_INET, host.c_str(), &a.sin_addr) != 1) {
    s.close();
    return s;
  }
  if (bind(s.get(), (sockaddr*)&a, sizeof(a)) != 0) {
    s.close();
    return Socket();
  }
  if (listen(s.get(), 128) != 0) {
    s.close();
    return Socket();
  }
  return s;
}

Socket tcp_accept(sock_t listen_fd) {
  sockaddr_in a {};
  socklen_t sl = sizeof(a);
  sock_t fd = accept(listen_fd, (sockaddr*)&a, &sl);
  if (fd == INVALID_SOCKET) return Socket();
  set_keepalive(fd);
  return Socket(fd);
}

Socket tcp_connect(const std::string& host, uint16_t port, int timeout_ms) {
  addrinfo hints {};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  addrinfo* res = nullptr;
  std::string ps = std::to_string(port);
  if (getaddrinfo(host.c_str(), ps.c_str(), &hints, &res) != 0 || !res) return Socket();
  Socket s = tcp_socket();
  if (!s.valid()) {
    freeaddrinfo(res);
    return s;
  }
#ifdef _WIN32
  u_long nb = 1;
  ioctlsocket(s.get(), FIONBIO, &nb);
#else
  int fl = fcntl(s.get(), F_GETFL, 0);
  fcntl(s.get(), F_SETFL, fl | O_NONBLOCK);
#endif
  int cr = connect(s.get(), res->ai_addr, (int)res->ai_addrlen);
  freeaddrinfo(res);
#ifdef _WIN32
  if (cr != 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
    s.close();
    return Socket();
  }
#else
  if (cr != 0 && errno != EINPROGRESS) {
    s.close();
    return Socket();
  }
#endif
  fd_set w, e;
  FD_ZERO(&w);
  FD_ZERO(&e);
  FD_SET(s.get(), &w);
  FD_SET(s.get(), &e);
  timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
  int sel = select((int)s.get() + 1, nullptr, &w, &e, &tv);
  if (sel <= 0) {
    s.close();
    return Socket();
  }
  int err = 0;
  socklen_t el = sizeof(err);
  getsockopt(s.get(), SOL_SOCKET, SO_ERROR, (char*)&err, &el);
  if (err != 0) {
    s.close();
    return Socket();
  }
#ifdef _WIN32
  nb = 0;
  ioctlsocket(s.get(), FIONBIO, &nb);
#else
  fcntl(s.get(), F_SETFL, fl);
#endif
  set_keepalive(s.get());
  return s;
}

bool send_all(sock_t fd, const void* data, size_t n) {
  const char* p = (const char*)data;
  size_t off = 0;
  while (off < n) {
    int r = send(fd, p + off, (int)(n - off), 0);
    if (r <= 0) return false;
    off += (size_t)r;
  }
  return true;
}

bool recv_all(sock_t fd, void* data, size_t n) {
  char* p = (char*)data;
  size_t off = 0;
  while (off < n) {
    int r = recv(fd, p + off, (int)(n - off), 0);
    if (r <= 0) return false;
    off += (size_t)r;
  }
  return true;
}

void shutdown_both(sock_t fd) {
#ifdef _WIN32
  shutdown(fd, SD_BOTH);
#else
  shutdown(fd, SHUT_RDWR);
#endif
}

void poke_listener(sock_t fd) {
  sockaddr_storage ss {};
  socklen_t sl = sizeof(ss);
  if (getsockname(fd, (sockaddr*)&ss, &sl) != 0) return;
  if (ss.ss_family == AF_INET) {
    auto* in = (sockaddr_in*)&ss;
    uint16_t port = ntohs(in->sin_port);
    if (in->sin_addr.s_addr == htonl(INADDR_ANY)) {
      tcp_connect("127.0.0.1", port, 1000);
      return;
    }
    char ip[INET_ADDRSTRLEN];
    if (inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip))) tcp_connect(ip, port, 1000);
    return;
  }
#ifndef _WIN32
  if (ss.ss_family == AF_UNIX) {
    int c = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (c < 0) return;
    ::connect(c, (sockaddr*)&ss, sl);
    ::close(c);
  }
#endif
}

void splice_sockets(sock_t a, sock_t b) {
  std::atomic<bool> done{false};
  auto copy = [&](sock_t in, sock_t out) {
    char buf[32 * 1024];
    while (!done.load() && !g_stop.load()) {
      int n = recv(in, buf, sizeof(buf), 0);
      if (n <= 0) break;
      if (!send_all(out, buf, (size_t)n)) break;
    }
#ifdef _WIN32
    shutdown(out, SD_SEND);
#else
    shutdown(out, SHUT_WR);
#endif
    done.store(true);
  };
  std::thread t1(copy, a, b);
  std::thread t2(copy, b, a);
  t1.join();
  t2.join();
}

bool parse_cidr(const std::string& s, Cidr& out) {
  auto pos = s.find('/');
  std::string ip = pos == std::string::npos ? s : s.substr(0, pos);
  int bits = pos == std::string::npos ? 32 : atoi(s.c_str() + pos + 1);
  if (bits < 0 || bits > 32) return false;
  in_addr a {};
  if (inet_pton(AF_INET, ip.c_str(), &a) != 1) return false;
  uint32_t addr = ntohl(a.s_addr);
  uint32_t mask = bits == 0 ? 0 : (bits == 32 ? 0xffffffffu : (~0u << (32 - bits)));
  out.net = addr & mask;
  out.mask = mask;
  return true;
}

bool cidr_match(const std::vector<Cidr>& list, sock_t fd) {
  if (list.empty()) return true;
  sockaddr_in a {};
  socklen_t sl = sizeof(a);
  if (getpeername(fd, (sockaddr*)&a, &sl) != 0 || a.sin_family != AF_INET) return false;
  uint32_t ip = ntohl(a.sin_addr.s_addr);
  for (auto& c : list) {
    if ((ip & c.mask) == c.net) return true;
  }
  return false;
}

void request_stop() { g_stop.store(true); }

#ifdef _WIN32
static BOOL WINAPI console_handler(DWORD t) {
  if (t == CTRL_C_EVENT || t == CTRL_BREAK_EVENT || t == CTRL_CLOSE_EVENT) {
    request_stop();
    return TRUE;
  }
  return FALSE;
}
void install_signal_handlers() { SetConsoleCtrlHandler(console_handler, TRUE); }
#else
static void on_sig(int) { request_stop(); }
void install_signal_handlers() {
  signal(SIGINT, on_sig);
  signal(SIGTERM, on_sig);
  signal(SIGPIPE, SIG_IGN);
}
#endif

std::string exe_path() {
#ifdef _WIN32
  char buf[MAX_PATH];
  DWORD n = GetModuleFileNameA(nullptr, buf, MAX_PATH);
  return n ? std::string(buf, n) : std::string();
#else
  char buf[PATH_MAX];
  ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
  if (n > 0) {
    buf[n] = 0;
    return buf;
  }
  return {};
#endif
}

std::string abs_path(const std::string& p) {
#ifdef _WIN32
  char buf[MAX_PATH];
  DWORD n = GetFullPathNameA(p.c_str(), MAX_PATH, buf, nullptr);
  return n ? std::string(buf, n) : p;
#else
  char buf[PATH_MAX];
  if (realpath(p.c_str(), buf)) return buf;
  return p;
#endif
}
