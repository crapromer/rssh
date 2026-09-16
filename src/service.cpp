#include "service.h"

#include "config.h"
#include "net.h"
#include "roles.h"

#include <cstdlib>
#include <fstream>

#ifdef _WIN32

static std::string role_name(const std::string& role) { return role == "server" ? "rssh-server" : "rssh-client"; }

static std::string quote(const std::string& s) { return "\"" + s + "\""; }

static int run_role(const std::string& role, const std::string& config_path) {
  std::string err;
  if (role == "server") {
    ServerConfig cfg;
    if (!load_server_config(config_path, cfg, err)) {
      log_line("%s", err.c_str());
      return 1;
    }
    return run_server(cfg);
  }
  ClientConfig cfg;
  if (!load_client_config(config_path, cfg, err)) {
    log_line("%s", err.c_str());
    return 1;
  }
  return run_client(cfg);
}

static SERVICE_STATUS_HANDLE g_ssh = nullptr;
static SERVICE_STATUS g_st {};
static HANDLE g_stop_ev = nullptr;
static std::string g_role, g_cfg;

static void set_state(DWORD s, DWORD exit_code = 0) {
  g_st.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  g_st.dwCurrentState = s;
  g_st.dwWin32ExitCode = exit_code;
  g_st.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
  g_st.dwWaitHint = 3000;
  if (g_ssh) SetServiceStatus(g_ssh, &g_st);
}

static void WINAPI svc_ctrl(DWORD c) {
  if (c == SERVICE_CONTROL_STOP || c == SERVICE_CONTROL_SHUTDOWN) {
    set_state(SERVICE_STOP_PENDING);
    request_stop();
    if (g_stop_ev) SetEvent(g_stop_ev);
  }
}

static void WINAPI svc_main(DWORD, LPSTR*) {
  g_ssh = RegisterServiceCtrlHandlerA(role_name(g_role).c_str(), svc_ctrl);
  set_state(SERVICE_RUNNING);
  g_stop_ev = CreateEventA(nullptr, TRUE, FALSE, nullptr);
  int rc = run_role(g_role, g_cfg);
  set_state(SERVICE_STOPPED, rc ? ERROR_SERVICE_SPECIFIC_ERROR : 0);
}

int run_windows_service(const std::string& role, const std::string& config_path) {
  g_role = role;
  g_cfg = config_path;
  SERVICE_TABLE_ENTRYA tab[] = {{(LPSTR)role_name(role).c_str(), svc_main}, {nullptr, nullptr}};
  if (!StartServiceCtrlDispatcherA(tab)) return (int)GetLastError();
  return 0;
}

bool service_mode() { return false; }

static int sc_cmd(const std::string& cmd) {
  return system(("sc.exe " + cmd).c_str());
}

int service_control(const std::string& action, const std::string& role, const std::string& config_path) {
  std::string name = role_name(role);
  std::string bin = quote(exe_path()) + " " + role + " --config " + quote(abs_path(config_path)) + " --service";
  if (action == "install") {
    std::string create = "create " + name + " binPath= " + quote(bin) + " start= auto DisplayName= " + quote("rssh " + role);
    if (sc_cmd(create) != 0) return 1;
    sc_cmd("description " + name + " \"rssh reverse SSH tunnel " + role + "\"");
    sc_cmd("failure " + name + " reset= 86400 actions= restart/3000/restart/5000/restart/10000");
    sc_cmd("start " + name);
    log_line("installed and started %s", name.c_str());
    return 0;
  }
  if (action == "uninstall") {
    sc_cmd("stop " + name);
    return sc_cmd("delete " + name) == 0 ? 0 : 1;
  }
  if (action == "start") return sc_cmd("start " + name) == 0 ? 0 : 1;
  if (action == "stop") return sc_cmd("stop " + name) == 0 ? 0 : 1;
  if (action == "restart") {
    sc_cmd("stop " + name);
    return sc_cmd("start " + name) == 0 ? 0 : 1;
  }
  if (action == "status") return sc_cmd("query " + name);
  log_line("unknown action %s", action.c_str());
  return 1;
}

#else

#include <cstdlib>

bool service_mode() { return false; }
int run_windows_service(const std::string&, const std::string&) { return 1; }

static std::string unit_name(const std::string& role) { return std::string("rssh-") + role + ".service"; }

static std::string unit_body(const std::string& role, const std::string& config_path) {
  std::string bin = exe_path();
  if (bin.empty()) bin = "rssh";
  return std::string("[Unit]\nDescription=rssh reverse SSH tunnel (") + role +
         ")\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart=" + bin +
         " " + role + " --config " + abs_path(config_path) +
         "\nRestart=always\nRestartSec=3\nLimitNOFILE=65535\n\n[Install]\nWantedBy=multi-user.target\n";
}

int service_control(const std::string& action, const std::string& role, const std::string& config_path) {
  std::string unit = unit_name(role);
  std::string path = std::string("/etc/systemd/system/") + unit;
  if (action == "install") {
    if (!write_text_file(path, unit_body(role, config_path))) {
      log_line("cannot write %s (need root?)", path.c_str());
      return 1;
    }
    system("systemctl daemon-reload");
    std::string en = "systemctl enable --now " + unit;
    int rc = system(en.c_str());
    log_line("installed %s", path.c_str());
    return rc == 0 ? 0 : 1;
  }
  if (action == "uninstall") {
    std::string cmd = "systemctl disable --now " + unit;
    system(cmd.c_str());
    unlink(path.c_str());
    system("systemctl daemon-reload");
    return 0;
  }
  if (action == "start" || action == "stop" || action == "restart" || action == "status") {
    std::string cmd = "systemctl " + action + " " + unit;
    return system(cmd.c_str()) == 0 ? 0 : 1;
  }
  log_line("unknown action %s", action.c_str());
  return 1;
}

#endif
