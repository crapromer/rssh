#include "control.h"

#include "config.h"
#include "net.h"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <exception>
#include <fstream>
#include <thread>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

void ControlGate::set_ok() {
  std::lock_guard<std::mutex> lk(mu_);
  ok_ = true;
  done_ = true;
  cv_.notify_all();
}

void ControlGate::set_fail() {
  std::lock_guard<std::mutex> lk(mu_);
  ok_ = false;
  done_ = true;
  cv_.notify_all();
}

bool ControlGate::wait_ok() {
  std::unique_lock<std::mutex> lk(mu_);
  cv_.wait(lk, [&] { return done_; });
  return ok_;
}

static bool write_sock(sock_t fd, const std::string& s) { return send_all(fd, s.data(), s.size()); }

static std::string read_line(sock_t fd) {
  std::string line;
  char c;
  while (line.size() < 8192) {
    int n = recv(fd, &c, 1, 0);
    if (n < 0) {
#ifdef _WIN32
      if (WSAGetLastError() == WSAEINTR) continue;
#else
      if (errno == EINTR) continue;
#endif
      return {};
    }
    if (n == 0) return {};
    if (c == '\n') return line;
    if (c != '\r') line.push_back(c);
  }
  return {};
}

static std::string read_all(sock_t fd) {
  std::string out;
  char buf[1024];
  while (out.size() < 65536) {
    int n = recv(fd, buf, sizeof(buf), 0);
    if (n < 0) {
#ifdef _WIN32
      if (WSAGetLastError() == WSAEINTR) continue;
#else
      if (errno == EINTR) continue;
#endif
      break;
    }
    if (n == 0) break;
    out.append(buf, buf + n);
  }
  return out;
}

static void handle_one(sock_t fd, const std::function<std::string(const std::string&)>& handler) {
  std::string line = read_line(fd);
  std::string resp;
  try {
    resp = handler(line);
  } catch (const std::exception& e) {
    resp = std::string("ERR ") + e.what() + "\n";
  }
  if (resp.empty() || resp.back() != '\n') resp.push_back('\n');
  write_sock(fd, resp);
}

#ifdef _WIN32

static std::string port_path() { return rssh_dir() + "\\control.port"; }

static uint16_t read_port_file() {
  std::ifstream in(port_path());
  int port = 0;
  in >> port;
  if (port <= 0 || port > 65535) return 0;
  return (uint16_t)port;
}

void serve_control(const std::function<std::string(const std::string&)>& handler, ControlGate& gate) {
  std::string err;
  if (!ensure_rssh_dir(err)) {
    log_line("%s", err.c_str());
    gate.set_fail();
    return;
  }
  uint16_t existing = read_port_file();
  if (existing && tcp_connect("127.0.0.1", existing, 300).valid()) {
    log_line("already running");
    gate.set_fail();
    return;
  }
  Socket ln = tcp_listen("127.0.0.1", 0);
  if (!ln.valid()) {
    log_line("control listen: %s", last_net_error().c_str());
    gate.set_fail();
    return;
  }
  sockaddr_in bound {};
  socklen_t sl = sizeof(bound);
  if (getsockname(ln.get(), (sockaddr*)&bound, &sl) != 0) {
    gate.set_fail();
    return;
  }
  uint16_t port = ntohs(bound.sin_port);
  if (!write_text_file(port_path(), std::to_string(port) + "\n")) {
    log_line("cannot write %s", port_path().c_str());
    gate.set_fail();
    return;
  }
  std::thread waiter([&ln] {
    while (!g_stop.load()) std::this_thread::sleep_for(std::chrono::milliseconds(200));
    if (ln.valid()) poke_listener(ln.get());
  });
  gate.set_ok();
  while (!g_stop.load()) {
    Socket c = tcp_accept(ln.get());
    if (!c.valid()) {
      if (g_stop.load()) break;
      continue;
    }
    if (g_stop.load()) break;
    handle_one(c.get(), handler);
  }
  waiter.join();
  ln.close();
  std::remove(port_path().c_str());
}

bool control_call(const std::string& request, std::string& response, std::string& err) {
  uint16_t port = read_port_file();
  if (!port) {
    err = "service is not running";
    return false;
  }
  Socket s = tcp_connect("127.0.0.1", port, 2000);
  if (!s.valid()) {
    err = "service is not running";
    return false;
  }
  std::string req = request;
  if (req.empty() || req.back() != '\n') req.push_back('\n');
  if (!write_sock(s.get(), req)) {
    err = "service is not running";
    return false;
  }
  response = read_all(s.get());
  if (response.empty()) {
    err = "empty control response";
    return false;
  }
  return true;
}

#else

static std::string sock_path() { return rssh_dir() + "/control.sock"; }

static bool fill_addr(sockaddr_un& addr, const std::string& path) {
  if (path.size() >= sizeof(addr.sun_path)) return false;
  std::memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.c_str(), path.size());
  return true;
}

void serve_control(const std::function<std::string(const std::string&)>& handler, ControlGate& gate) {
  std::string err;
  if (!ensure_rssh_dir(err)) {
    log_line("%s", err.c_str());
    gate.set_fail();
    return;
  }
  std::string path = sock_path();
  sockaddr_un addr {};
  if (!fill_addr(addr, path)) {
    log_line("control path too long");
    gate.set_fail();
    return;
  }
  int lockfd = ::open((rssh_dir() + "/control.lock").c_str(), O_CREAT | O_RDWR, 0600);
  if (lockfd < 0 || ::flock(lockfd, LOCK_EX | LOCK_NB) != 0) {
    if (lockfd >= 0) ::close(lockfd);
    log_line("already running");
    gate.set_fail();
    return;
  }
  int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    log_line("control socket: %s", last_net_error().c_str());
    ::close(lockfd);
    gate.set_fail();
    return;
  }
  ::unlink(path.c_str());
  if (::bind(fd, (sockaddr*)&addr, sizeof(addr)) != 0 || ::listen(fd, 16) != 0) {
    log_line("control bind: %s", last_net_error().c_str());
    ::close(fd);
    ::close(lockfd);
    gate.set_fail();
    return;
  }
  ::chmod(path.c_str(), 0600);
  std::thread waiter([&addr] {
    while (!g_stop.load()) std::this_thread::sleep_for(std::chrono::milliseconds(200));
    int poke = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (poke >= 0) {
      ::connect(poke, (sockaddr*)&addr, sizeof(addr));
      ::close(poke);
    }
  });
  gate.set_ok();
  while (!g_stop.load()) {
    int client = ::accept(fd, nullptr, nullptr);
    if (client < 0) {
      if (g_stop.load() || errno == EINTR) {
        if (g_stop.load()) break;
        continue;
      }
      break;
    }
    if (g_stop.load()) {
      ::close(client);
      break;
    }
    handle_one(client, handler);
    ::close(client);
  }
  ::close(fd);
  waiter.join();
  ::unlink(path.c_str());
  ::close(lockfd);
}

bool control_call(const std::string& request, std::string& response, std::string& err) {
  std::string path = sock_path();
  sockaddr_un addr {};
  int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0 || !fill_addr(addr, path) || ::connect(fd, (sockaddr*)&addr, sizeof(addr)) != 0) {
    if (fd >= 0) ::close(fd);
    err = "service is not running";
    return false;
  }
  std::string req = request;
  if (req.empty() || req.back() != '\n') req.push_back('\n');
  if (!write_sock(fd, req)) {
    ::close(fd);
    err = "service is not running";
    return false;
  }
  response = read_all(fd);
  ::close(fd);
  if (response.empty()) {
    err = "empty control response";
    return false;
  }
  return true;
}

#endif
