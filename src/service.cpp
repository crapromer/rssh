#include "service.h"

#include "config.h"
#include "net.h"
#include "roles.h"

#include <cstdio>
#include <cstdlib>
#include <string>

static int run_foreground() {
  std::string role, err;
  if (!read_role(role, err)) {
    fprintf(stderr, "%s\n", err.c_str());
    return 1;
  }
  if (role == "server") {
    ServerConfig cfg;
    if (!load_server_config(server_conf_path(), cfg, err)) {
      fprintf(stderr, "%s\n", err.c_str());
      return 1;
    }
    return run_server(cfg);
  }
  if (role == "client") {
    ClientConfig cfg;
    if (!load_client_config(client_conf_path(), cfg, err)) {
      fprintf(stderr, "%s\n", err.c_str());
      return 1;
    }
    return run_client(cfg);
  }
  fprintf(stderr, "invalid role\n");
  return 1;
}

#ifdef _WIN32

static std::string quote(const std::string& s) { return "\"" + s + "\""; }

static SERVICE_STATUS_HANDLE g_ssh = nullptr;
static SERVICE_STATUS g_st {};
static HANDLE g_stop_ev = nullptr;

static void set_state(DWORD state, DWORD exit_code = 0) {
  g_st.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  g_st.dwCurrentState = state;
  g_st.dwWin32ExitCode = exit_code;
  g_st.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
  g_st.dwWaitHint = 3000;
  if (g_ssh) SetServiceStatus(g_ssh, &g_st);
}

static void WINAPI svc_ctrl(DWORD code) {
  if (code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN) {
    set_state(SERVICE_STOP_PENDING);
    request_stop();
    if (g_stop_ev) SetEvent(g_stop_ev);
  }
}

static void WINAPI svc_main(DWORD, LPSTR*) {
  g_ssh = RegisterServiceCtrlHandlerA("rssh", svc_ctrl);
  set_state(SERVICE_RUNNING);
  g_stop_ev = CreateEventA(nullptr, TRUE, FALSE, nullptr);
  int rc = run_foreground();
  set_state(SERVICE_STOPPED, rc ? ERROR_SERVICE_SPECIFIC_ERROR : 0);
}

int run_configured() {
  SERVICE_TABLE_ENTRYA tab[] = {{(LPSTR) "rssh", svc_main}, {nullptr, nullptr}};
  if (StartServiceCtrlDispatcherA(tab)) return 0;
  if (GetLastError() != ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) return (int)GetLastError();
  return run_foreground();
}

static int sc_cmd(const std::string& cmd) { return std::system(("sc.exe " + cmd).c_str()) == 0 ? 0 : 1; }

int service_control(const std::string& action) {
  std::string err;
  if (action == "install") {
    std::string role;
    if (!read_role(role, err)) {
      fprintf(stderr, "%s\n", err.c_str());
      return 1;
    }
    std::string bin = quote(quote(exe_path()) + " run");
    std::string create =
        "create rssh binPath= " + bin + " start= auto DisplayName= " + quote("rssh");
    if (sc_cmd(create) != 0) return 1;
    sc_cmd("description rssh \"rssh reverse SSH tunnel\"");
    sc_cmd("failure rssh reset= 86400 actions= restart/3000/restart/5000/restart/10000");
    printf("installed\n");
    return 0;
  }
  if (action == "start" || action == "stop") return sc_cmd(action + " rssh");
  if (action == "restart") {
    sc_cmd("stop rssh");
    return sc_cmd("start rssh");
  }
  if (action == "status") return sc_cmd("query rssh");
  fprintf(stderr, "usage: rssh service install|start|stop|restart|status\n");
  return 2;
}

#else

static int run_system(const std::string& cmd) { return std::system(cmd.c_str()) == 0 ? 0 : 1; }

static std::string unit_path() { return "/etc/systemd/system/rssh.service"; }

static std::string unit_body() {
  std::string bin = exe_path();
  if (bin.empty()) bin = "rssh";
  return "[Unit]\nDescription=rssh reverse SSH tunnel\nAfter=network-online.target\nWants=network-online.target\n\n"
         "[Service]\nType=simple\nExecStart=\"" +
         bin +
         "\" run\nRestart=always\nRestartSec=3\nLimitNOFILE=65535\n\n"
         "[Install]\nWantedBy=multi-user.target\n";
}

int run_configured() { return run_foreground(); }

int service_control(const std::string& action) {
  if (action == "install") {
    std::string role, err;
    if (!read_role(role, err)) {
      fprintf(stderr, "%s\n", err.c_str());
      return 1;
    }
    if (!write_text_file(unit_path(), unit_body())) {
      fprintf(stderr, "cannot write %s\n", unit_path().c_str());
      return 1;
    }
    if (run_system("systemctl daemon-reload") != 0) return 1;
    if (run_system("systemctl enable rssh.service") != 0) return 1;
    printf("installed\n");
    return 0;
  }
  if (action == "start" || action == "stop" || action == "restart" || action == "status") {
    return run_system("systemctl --no-pager " + action + " rssh.service");
  }
  fprintf(stderr, "usage: rssh service install|start|stop|restart|status\n");
  return 2;
}

#endif
