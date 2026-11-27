// trampoline.h
#pragma once
#include <windows.h>

struct HookHandle {
    void* targetFunc = nullptr;
    void* trampoline = nullptr;
    size_t stolenLength = 0;
    BYTE originalBytes[32] = {};
};

bool InstallInlineHook(void* targetFunc, void* hookFunc, HookHandle& outHandle, void** originalFuncOut);
bool RemoveInlineHook(HookHandle& handle);
