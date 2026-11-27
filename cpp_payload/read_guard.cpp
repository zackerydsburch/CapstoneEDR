// read_guard.cpp
//
// Single-API hook: ReadFile only. CreateFileW (as a setup for memory-mapped
// reads) and ReadProcessMemory (direct theft from another process's memory)
// are known, discussed gaps - see README.md - deferred until this hook is
// verified stable against a real target process.
//
// ReadFile takes a HANDLE, not a path, so the hook resolves the handle back
// to a path via GetFinalPathNameByHandleW before checking it against the
// protected-directory list.
//
// Build: cl /EHsc /std:c++17 /LD read_guard.cpp trampoline.cpp ^
//        module_attribution.cpp ipc_common.cpp ^
//        /link ws2_32.lib wintrust.lib crypt32.lib psapi.lib

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <psapi.h>
#include <string>
#include <vector>
#include "trampoline.h"
#include "module_attribution.h"
#include "ipc_common.h"

static HookHandle g_hook;

typedef BOOL(WINAPI* ReadFile_t)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
static ReadFile_t g_originalReadFile = nullptr;

static CRITICAL_SECTION g_protectedLock;
static std::vector<std::wstring> g_protectedDirs;

static std::string NarrowFromWide(const std::wstring& wide) {
    if (wide.empty()) return std::string();
    int len = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (len <= 0) return std::string();
    std::string out(len - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), -1, &out[0], len, nullptr, nullptr);
    return out;
}

// NOTE (found during live testing, 2026-11-24): this used to be a plain
// "starts with" check, so protecting C:\...\Protected also matched sibling
// folders such as C:\...\Protected 2 or C:\...\Protected_old. A match now
// has to end exactly at a folder boundary: the path is the folder itself,
// or the next character after the folder name is a backslash.
static bool IsProtectedPath(const std::wstring& path) {
    EnterCriticalSection(&g_protectedLock);
    bool isProtected = false;
    for (const auto& dir : g_protectedDirs) {
        if (dir.empty() || path.size() < dir.size() ||
            _wcsnicmp(path.c_str(), dir.c_str(), dir.size()) != 0) {
            continue;
        }
        bool atBoundary = path.size() == dir.size()   // the folder itself
            || dir.back() == L'\\'                      // entry already ends in '\' (e.g. "C:\")
            || path[dir.size()] == L'\\';               // a file or folder inside it
        if (atBoundary) {
            isProtected = true;
            break;
        }
    }
    LeaveCriticalSection(&g_protectedLock);
    return isProtected;
}

// NOTE (found during manual code-trace + live testing, 2026-11-10): earlier
// builds compared this resolved path directly against protected-dir
// entries, but GetFinalPathNameByHandleW(..., FILE_NAME_NORMALIZED) always
// returns the path with a "\\?\" extended-length prefix (e.g.
// "\\?\C:\Users\you\..."), while SetProtectedDirs stores the plain
// drive-letter strings the injector passes on its command line (e.g.
// "C:\Users\you\..."). That prefix mismatch meant IsProtectedPath's prefix
// comparison could never match, so the protected-directory check silently
// never fired. Fixed by stripping the "\\?\" prefix here so both sides
// compare in the same plain form.
static std::wstring ResolvePathFromHandle(HANDLE hFile) {
    wchar_t path[MAX_PATH] = {};
    DWORD len = GetFinalPathNameByHandleW(hFile, path, MAX_PATH, FILE_NAME_NORMALIZED);
    if (len == 0 || len >= MAX_PATH) return L"";

    std::wstring result = path;
    const std::wstring extendedPrefix = L"\\\\?\\";
    if (result.compare(0, extendedPrefix.size(), extendedPrefix) == 0) {
        result = result.substr(extendedPrefix.size());
    }
    return result;
}

static std::string DescribeCaller(const CallerInfo& caller) {
    if (!caller.backedByFile) {
        return "ANONYMOUS MEMORY (no backing file on disk)";
    }
    std::string desc = "Module: " + NarrowFromWide(caller.modulePath);
    if (caller.signatureValid) {
        desc += " | Signed by: " +
            (caller.signerName.empty() ? std::string("(unknown signer)") : NarrowFromWide(caller.signerName));
    } else {
        desc += " | [UNSIGNED or signature invalid]";
    }
    return desc;
}

static thread_local bool t_inHook = false;

static BOOL WINAPI HookedReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead,
    LPDWORD lpNumberOfBytesRead, LPOVERLAPPED lpOverlapped) {

    // Guard against re-entering our own hook. InspectCaller's Authenticode
    // check (WinVerifyTrust/CryptQueryObject) performs its own ReadFile
    // calls internally - without this guard, those calls re-enter this same
    // hook, which calls InspectCaller again, which reads more files, and so
    // on, recursing until the stack is exhausted. (Found during real
    // testing 2026-11-10 - the first test run crashed the target process
    // and the alert server this way.)
    if (t_inHook) {
        return g_originalReadFile(hFile, lpBuffer, nNumberOfBytesToRead, lpNumberOfBytesRead, lpOverlapped);
    }
    t_inHook = true;
    struct ReentryReset { ~ReentryReset() { t_inHook = false; } } resetGuard;

    std::wstring path = ResolvePathFromHandle(hFile);
    bool pathIsProtected = !path.empty() && IsProtectedPath(path);

    // _ReturnAddress() here is the address inside the real caller's code
    // that the "call ReadFile" instruction will return to once we're done -
    // i.e. exactly "who called ReadFile", not our own code.
    CallerInfo caller = InspectCaller(_ReturnAddress());
    bool unbackedCaller = caller.resolved && !caller.backedByFile;

    if (pathIsProtected || unbackedCaller) {
        std::string subject = path.empty() ? "(unresolved handle)" : NarrowFromWide(path);
        std::string reason = pathIsProtected && unbackedCaller ? "protected path + unbacked caller"
            : pathIsProtected ? "protected path"
            : "unbacked caller";
        std::string detail = DescribeCaller(caller) + " | Reason: " + reason;

        bool allowed = SendAlertAndGetDecision("FILE", GetCurrentProcessId(), subject, detail);
        if (!allowed) {
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
    }

    return g_originalReadFile(hFile, lpBuffer, nNumberOfBytesToRead, lpNumberOfBytesRead, lpOverlapped);
}

// Called remotely by injector.cpp after injection. Paths are passed as one
// '|'-delimited wide string so the injector only has to marshal a single
// buffer across process boundaries. Entries are stored exactly as given on
// the command line (plain drive-letter form) - see the note above
// ResolvePathFromHandle for why that now matters.
extern "C" __declspec(dllexport) void SetProtectedDirs(const wchar_t* pathsJoinedByPipe) {
    EnterCriticalSection(&g_protectedLock);
    g_protectedDirs.clear();
    std::wstring all(pathsJoinedByPipe);
    size_t start = 0;
    while (start <= all.size()) {
        size_t sep = all.find(L'|', start);
        if (sep == std::wstring::npos) sep = all.size();
        if (sep > start) g_protectedDirs.push_back(all.substr(start, sep - start));
        start = sep + 1;
    }
    LeaveCriticalSection(&g_protectedLock);
}

static bool InstallReadFileHook() {
    // kernel32.dll's ReadFile is often just a forwarder to kernelbase.dll's
    // real implementation, and many processes' imports bind directly to
    // kernelbase.dll, bypassing kernel32.dll's copy entirely. Hook
    // kernelbase.dll directly so we patch the code path actually executed.
    // (Found during real testing 2026-11-10 - hooking kernel32.dll's copy
    // never fired for cmd.exe's own ReadFile calls.)
    HMODULE module = GetModuleHandleW(L"kernelbase.dll");
    if (!module) {
        module = GetModuleHandleW(L"kernel32.dll");
    }
    if (!module) return false;

    void* target = (void*)GetProcAddress(module, "ReadFile");
    if (!target) return false;
    return InstallInlineHook(target, (void*)HookedReadFile, g_hook, (void**)&g_originalReadFile);
}

BOOL APIENTRY DllMain(HMODULE, DWORD reason, LPVOID) {
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        InitializeCriticalSection(&g_protectedLock);
        InitIpc(9999);
        InstallReadFileHook();
        break;
    case DLL_PROCESS_DETACH:
        RemoveInlineHook(g_hook);
        ShutdownIpc();
        DeleteCriticalSection(&g_protectedLock);
        break;
    }
    return TRUE;
}
