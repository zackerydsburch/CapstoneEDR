// ipc_common.cpp
//
// Fail-closed alert/decision socket to EDRServer.java on 127.0.0.1:9999.
// Protocol: send "kind|pid|subject|detail\n", read back a single byte
// reply: 'A' (allow) or 'K' (kill/deny).
//
// Build: part of read_guard.dll - see CMakeLists.txt / read_guard.cpp's
// header comment for the full cl.exe command line.
 
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <string>
#include "ipc_common.h"
 
static CRITICAL_SECTION g_lock;
static bool g_lockInit = false;
static SOCKET g_socket = INVALID_SOCKET;
 
// Short timeout used only to detect a dead/wedged server quickly during
// connect and the initial send. This is NOT how long a human gets to
// respond - see the comment inside SendAlertAndGetDecision for that.
static const DWORD kConnectHealthTimeoutMs = 5000;
 
static bool ConnectSocket(int port) {
    g_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_socket == INVALID_SOCKET) return false;
 
    setsockopt(g_socket, SOL_SOCKET, SO_RCVTIMEO,
        (char*)&kConnectHealthTimeoutMs, sizeof(kConnectHealthTimeoutMs));
    setsockopt(g_socket, SOL_SOCKET, SO_SNDTIMEO,
        (char*)&kConnectHealthTimeoutMs, sizeof(kConnectHealthTimeoutMs));
 
    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u_short)port);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
 
    if (connect(g_socket, (sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        closesocket(g_socket);
        g_socket = INVALID_SOCKET;
        return false;
    }
    return true;
}
 
bool InitIpc(unsigned short port) {
    WSADATA wsaData;
    WSAStartup(MAKEWORD(2, 2), &wsaData);
    InitializeCriticalSection(&g_lock);
    g_lockInit = true;
    // Connect eagerly at DLL load so the first real alert doesn't pay a
    // connect-time delay. Known side effect: EDRServer.java's accept()
    // thread will see this connection sit idle and its own 5s read
    // timeout on the incoming alert line will fire and log "Connection
    // error: Read timed out" if nothing gets flagged for a while - that's
    // expected noise, not a failure. SendAlertAndGetDecision's retry loop
    // below reconnects fresh if this stale connection turns out to be dead
    // by the time there's an actual alert to send.
    return ConnectSocket(port);
}
 
void ShutdownIpc() {
    if (g_socket != INVALID_SOCKET) {
        closesocket(g_socket);
        g_socket = INVALID_SOCKET;
    }
    if (g_lockInit) {
        DeleteCriticalSection(&g_lock);
        g_lockInit = false;
    }
    WSACleanup();
}
 
bool SendAlertAndGetDecision(const std::string& kind, DWORD pid,
    const std::string& subject, const std::string& detail) {
    if (!g_lockInit) return false; // InitIpc was never called - deny
 
    EnterCriticalSection(&g_lock);
 
    char message[2048];
    _snprintf_s(message, sizeof(message), _TRUNCATE, "%s|%lu|%s|%s\n",
        kind.c_str(), pid, subject.c_str(), detail.c_str());
 
    bool allowed = false;
 
    // Reconnect here ONLY if the socket is already known-dead (e.g. the
    // eager pre-connect from InitIpc that nothing was ever sent on). This
    // is the sole retry point before send() - a stale connection is a
    // connection problem, not a decision problem.
    if (g_socket == INVALID_SOCKET) {
        ConnectSocket(9999);
    }
 
    if (g_socket != INVALID_SOCKET) {
        int sent = send(g_socket, message, (int)strlen(message), 0);
        if (sent == SOCKET_ERROR) {
            // The socket we had turned out to be dead too - try exactly
            // once more with a brand new connection. Still only about
            // getting the alert delivered, not about the human's answer.
            closesocket(g_socket);
            g_socket = INVALID_SOCKET;
            if (ConnectSocket(9999)) {
                sent = send(g_socket, message, (int)strlen(message), 0);
            }
        }
 
        if (sent != SOCKET_ERROR) {
            // The alert is now actually in front of a human. From here on
            // we do NOT retry or resend: kConnectHealthTimeoutMs (5s) was
            // far too short for a person to read the console and answer,
            // so we extend it for this wait - but once that longer wait
            // also lapses, re-sending the same alert on a new connection
            // (the original design) just produced a second, confusing
            // pending card in the GUI and another full 2-minute cycle
            // instead of one clean denial. (Found via real testing,
            // 2026-11-11 - the timeout test kept cascading into repeat
            // alerts instead of failing closed once.) A timeout or a
            // dropped connection at this point both mean the same thing:
            // no explicit ALLOW was ever received, so we deny.
            DWORD decisionTimeoutMs = 120000; // 2 minutes
            setsockopt(g_socket, SOL_SOCKET, SO_RCVTIMEO,
                (char*)&decisionTimeoutMs, sizeof(decisionTimeoutMs));
 
            char reply[8] = {};
            int received = recv(g_socket, reply, sizeof(reply) - 1, 0);
            if (received > 0) {
                // Human answered (Allow or Kill) and the socket is still
                // healthy - keep it open and reuse it for the next alert,
                // same as before.
                allowed = (reply[0] == 'A');
            } else {
                // Timeout or dropped connection while waiting on the
                // decision. Fail closed, and reset the socket so the next,
                // independent alert starts from a known-good connection
                // instead of this now-unreliable one.
                closesocket(g_socket);
                g_socket = INVALID_SOCKET;
            }
        }
    }
 
    LeaveCriticalSection(&g_lock);
    return allowed;
}