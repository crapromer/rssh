#pragma once

#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>

class ControlGate {
 public:
  void set_ok();
  void set_fail();
  bool wait_ok();

 private:
  std::mutex mu_;
  std::condition_variable cv_;
  bool done_ = false;
  bool ok_ = false;
};

void serve_control(const std::function<std::string(const std::string&)>& handler, ControlGate& gate);
bool control_call(const std::string& request, std::string& response, std::string& err);
