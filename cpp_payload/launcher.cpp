// launcher.cpp -> CapstoneEDR.exe
//
// The single program the user runs. It is linked with a
// requireAdministrator manifest (see CMakeLists.txt), so Windows shows a UAC
// prompt and the whole EDR runs elevated - injector.exe needs that to open
// other processes. It then starts the Java console (EDRConsole.jar) using
// the Java runtime bundled in the release folder, and exits. Everything else
// (alert server, process watcher, injection) happens inside the console.
//
// Expected release folder layout (built by package.ps1):
//   CapstoneEDR.exe   injector.exe   read_guard.dll   EDRConsole.jar
//   README.md         runtime\bin\javaw.exe  (bundled Java runtime)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <string>

static std::wstring AppDirectory() {
    wchar_t path[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return L".";
    std::wstring full(path, len);
    size_t slash = full.find_last_of(L'\\');
    return slash == std::wstring::npos ? L"." : full.substr(0, slash);
}

static bool FileExists(const std::wstring& path) {
    DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

static void Fail(const std::wstring& message) {
    MessageBoxW(nullptr, message.c_str(), L"Capstone EDR", MB_OK | MB_ICONERROR);
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    std::wstring dir = AppDirectory();

    const wchar_t* required[] = { L"EDRConsole.jar", L"injector.exe", L"read_guard.dll" };
    for (const wchar_t* name : required) {
        if (!FileExists(dir + L"\\" + name)) {
            Fail(std::wstring(L"Capstone EDR is missing a file: ") + name +
                 L"\n\nRe-extract the full release zip into one folder and run CapstoneEDR.exe from there.");
            return 1;
        }
    }

    // Prefer the bundled runtime so the user doesn't need Java installed.
    std::wstring javaw = dir + L"\\runtime\\bin\\javaw.exe";
    if (!FileExists(javaw)) javaw = L"javaw.exe"; // fall back to an installed Java on PATH

    std::wstring cmdLine = L"\"" + javaw + L"\" -jar \"" + dir + L"\\EDRConsole.jar\"";

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(nullptr, &cmdLine[0], nullptr, nullptr, FALSE, 0,
                        nullptr, dir.c_str(), &si, &pi)) {
        Fail(L"Capstone EDR could not start its console (Java). Error code " +
             std::to_wstring(GetLastError()) +
             L".\n\nMake sure the runtime folder from the release zip is next to CapstoneEDR.exe.");
        return 1;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
