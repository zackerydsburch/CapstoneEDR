// injector.cpp
//
// Loads read_guard.dll into a target process by PID, then remotely calls
// its exported SetProtectedDirs() with the paths to protect. Manual
// injection only for this build - automatic process detection is deferred
// to the next iteration (see README.md).
//
// Usage: injector.exe <PID> <protected path> [more protected paths...]
//
// Build: cl /EHsc /std:c++17 injector.cpp /link psapi.lib ws2_32.lib

#include <windows.h>
#include <psapi.h>
#include <iostream>
#include <string>
#include <vector>

// LoadLibraryW maps a given DLL to the same offset from its own module base
// in every process that loads it (ASLR randomizes the base itself, but not
// the *offset* of an export within the module). So: resolve
// SetProtectedDirs's address in our own local copy of the DLL, subtract our
// local module's base to get the RVA, then add that RVA to the DLL's base
// *inside the target process* once it's loaded there.
static uintptr_t GetRemoteExportAddress(HMODULE remoteModule, const wchar_t* dllPath, const char* exportName) {
    HMODULE localModule = LoadLibraryExW(dllPath, nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (!localModule) return 0;

    FARPROC localExport = GetProcAddress(localModule, exportName);
    if (!localExport) {
        FreeLibrary(localModule);
        return 0;
    }

    uintptr_t rva = (uintptr_t)localExport - (uintptr_t)localModule;
    FreeLibrary(localModule);
    return (uintptr_t)remoteModule + rva;
}

// Finds the HMODULE of a just-injected DLL inside the target process by
// matching its filename against the target's loaded module list.
static HMODULE FindRemoteModule(HANDLE hProcess, const wchar_t* dllPath) {
    HMODULE modules[1024];
    DWORD needed;
    if (!EnumProcessModules(hProcess, modules, sizeof(modules), &needed)) return nullptr;

    const wchar_t* base = wcsrchr(dllPath, L'\\');
    wchar_t targetName[MAX_PATH];
    wcscpy_s(targetName, base ? base + 1 : dllPath);

    for (DWORD i = 0; i < needed / sizeof(HMODULE); i++) {
        wchar_t moduleName[MAX_PATH];
        if (GetModuleBaseNameW(hProcess, modules[i], moduleName, MAX_PATH)) {
            if (_wcsicmp(moduleName, targetName) == 0) return modules[i];
        }
    }
    return nullptr;
}

static bool CallRemoteFunction(HANDLE hProcess, uintptr_t remoteFuncAddr, const std::wstring& arg) {
    size_t bytes = (arg.size() + 1) * sizeof(wchar_t);
    LPVOID remoteArg = VirtualAllocEx(hProcess, nullptr, bytes, MEM_COMMIT, PAGE_READWRITE);
    if (!remoteArg) return false;

    bool ok = WriteProcessMemory(hProcess, remoteArg, arg.c_str(), bytes, nullptr) != 0;
    HANDLE hThread = nullptr;
    if (ok) {
        hThread = CreateRemoteThread(hProcess, nullptr, 0,
            (LPTHREAD_START_ROUTINE)remoteFuncAddr, remoteArg, 0, nullptr);
        ok = hThread != nullptr;
    }
    if (ok) {
        WaitForSingleObject(hThread, INFINITE);
        CloseHandle(hThread);
    }

    VirtualFreeEx(hProcess, remoteArg, 0, MEM_RELEASE);
    return ok;
}

static bool InjectDll(HANDLE hProcess, const wchar_t* dllPath) {
    size_t bytes = (wcslen(dllPath) + 1) * sizeof(wchar_t);
    LPVOID remotePath = VirtualAllocEx(hProcess, nullptr, bytes, MEM_COMMIT, PAGE_READWRITE);
    if (!remotePath) return false;

    bool ok = WriteProcessMemory(hProcess, remotePath, dllPath, bytes, nullptr) != 0;
    HANDLE hThread = nullptr;
    if (ok) {
        HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
        auto loadLibraryAddr = (LPTHREAD_START_ROUTINE)GetProcAddress(kernel32, "LoadLibraryW");
        hThread = CreateRemoteThread(hProcess, nullptr, 0, loadLibraryAddr, remotePath, 0, nullptr);
        ok = hThread != nullptr;
    }
    if (ok) {
        WaitForSingleObject(hThread, INFINITE);
        CloseHandle(hThread);
    }

    VirtualFreeEx(hProcess, remotePath, 0, MEM_RELEASE);
    return ok;
}

int wmain(int argc, wchar_t* argv[]) {
    if (argc < 3) {
        std::wcout << L"Usage: injector.exe <PID> <protected path> [more protected paths...]\n";
        return 1;
    }

    DWORD pid = wcstoul(argv[1], nullptr, 10);
    std::vector<std::wstring> protectedPaths(argv + 2, argv + argc);

    // Exit code 3 = deliberately skipped (not an error). The console now
    // injects into every new process, so it must not touch processes this
    // build can't safely protect.

    // Session 0 = Windows services. Nobody is there to answer an alert, so
    // a protected read would just block for the full decision timeout.
    DWORD sessionId = 0;
    if (ProcessIdToSessionId(pid, &sessionId) && sessionId == 0) {
        std::wcout << L"Skipped: PID " << pid << L" is a Windows service (session 0).\n";
        return 3;
    }

    HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!hProcess) {
        std::wcerr << L"Failed to open target process (PID " << pid
            << L"). Try running this injector as administrator.\n";
        return 1;
    }

    // read_guard.dll is 64-bit only. In a 32-bit (WOW64) process, the
    // 64-bit LoadLibraryW address passed to CreateRemoteThread below is
    // meaningless and the remote thread would crash the target - skip it.
    BOOL isWow64 = FALSE;
    if (IsWow64Process(hProcess, &isWow64) && isWow64) {
        std::wcout << L"Skipped: PID " << pid << L" is a 32-bit process (64-bit hook only).\n";
        CloseHandle(hProcess);
        return 3;
    }

    wchar_t dllPath[MAX_PATH];
    GetFullPathNameW(L"read_guard.dll", MAX_PATH, dllPath, nullptr);

    if (!InjectDll(hProcess, dllPath)) {
        std::wcerr << L"DLL injection failed.\n";
        CloseHandle(hProcess);
        return 1;
    }
    std::wcout << L"read_guard.dll injected into PID " << pid << L"\n";

    // Give DllMain(DLL_PROCESS_ATTACH) a moment to finish before calling
    // back into the DLL again.
    Sleep(250);

    HMODULE remoteModule = FindRemoteModule(hProcess, dllPath);
    if (!remoteModule) {
        std::wcerr << L"Injected, but could not locate the module in the target process - "
            L"protected paths were NOT set. The hook is active but unconfigured.\n";
        CloseHandle(hProcess);
        return 1;
    }

    uintptr_t remoteSetProtectedDirs = GetRemoteExportAddress(remoteModule, dllPath, "SetProtectedDirs");
    if (!remoteSetProtectedDirs) {
        std::wcerr << L"Could not resolve SetProtectedDirs in the target process.\n";
        CloseHandle(hProcess);
        return 1;
    }

    std::wstring joined;
    for (size_t i = 0; i < protectedPaths.size(); i++) {
        if (i > 0) joined += L'|';
        joined += protectedPaths[i];
    }

    if (!CallRemoteFunction(hProcess, remoteSetProtectedDirs, joined)) {
        std::wcerr << L"Failed to set protected paths in the target process.\n";
        CloseHandle(hProcess);
        return 1;
    }

    std::wcout << L"Protected paths set: " << joined << L"\n";
    CloseHandle(hProcess);
    return 0;
}
