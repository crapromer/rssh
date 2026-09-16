#pragma once

#include <string>

int service_control(const std::string& action, const std::string& role, const std::string& config_path);
bool service_mode();
int run_windows_service(const std::string& role, const std::string& config_path);
