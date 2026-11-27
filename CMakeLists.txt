cmake_minimum_required(VERSION 3.20)
project(CapstoneEDR CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Link the C++ runtime statically (/MT, /MTd) into every target, Zydis
# included, so users don't need the Visual C++ Redistributable installed.
# Must be set before add_subdirectory(zydis) to apply to it too.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

# Zydis, vendored as a git submodule at cpp_payload/zydis.
add_subdirectory(cpp_payload/zydis)

# The hooked DLL injected into the target process.
add_library(read_guard SHARED
    cpp_payload/read_guard.cpp
    cpp_payload/trampoline.cpp
    cpp_payload/module_attribution.cpp
    cpp_payload/ipc_common.cpp
)
target_link_libraries(read_guard PRIVATE Zydis ws2_32 wintrust crypt32 psapi)

# The injector, now run by the Java console instead of by hand.
add_executable(injector
    cpp_payload/injector.cpp
)
target_link_libraries(injector PRIVATE psapi ws2_32)

# CapstoneEDR.exe - the one program the user runs. WIN32 = no console
# window. The linker embeds a manifest asking for admin rights, so Windows
# shows a UAC prompt on launch.
add_executable(CapstoneEDR WIN32
    cpp_payload/launcher.cpp
)
target_compile_definitions(CapstoneEDR PRIVATE UNICODE _UNICODE)
target_link_options(CapstoneEDR PRIVATE "/MANIFESTUAC:level='requireAdministrator'")
