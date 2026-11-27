// ipc_common.h
#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <string>

#pragma comment(lib, "ws2_32.lib")

// Connects to EDRServer.java on 127.0.0.1:<port>. Call once at startup
// (DllMain's DLL_PROCESS_ATTACH).
bool InitIpc(unsigned short port = 9999);
void ShutdownIpc();

// Sends one alert and blocks for the human operator's Allow/Kill decision.
// Fail-closed: any connect/send/recv failure, or a dead/unreachable server,
// returns false (deny) rather than hanging or allowing the read through.
bool SendAlertAndGetDecision(const std::string& kind, DWORD pid,
    const std::string& subject, const std::string& detail);
