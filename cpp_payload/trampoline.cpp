// trampoline.cpp
//
// Requires Zydis (https://github.com/zyantific/zydis), vendored as a git
// submodule at cpp_payload/zydis and built from source via CMake (see
// CMakeLists.txt) - no vcpkg dependency.

#include "trampoline.h"
#include <Zydis/Zydis.h>
#include <cstring>

static constexpr size_t kJumpSize = 14; // FF25 00000000 + 8-byte absolute address

// "jmp qword ptr [rip+0]" followed by the 8-byte absolute target. This form
// needs no relative-offset range check, unlike a plain E9 relative jmp,
// which matters because kernel32 and our hook DLL can be more than +/-2GB
// apart in memory.
static void WriteAbsoluteJump(BYTE* at, void* destination) {
    at[0] = 0xFF;
    at[1] = 0x25;
    *(DWORD*)(at + 2) = 0;
    *(uint64_t*)(at + 6) = (uint64_t)destination;
}

// Decodes whole instructions starting at `address` until their combined
// length is enough to hold our 14-byte jump. Returns 0 if decoding fails
// (e.g. hit bad bytes) - caller should treat that as "don't hook this".
static size_t ComputeStolenLength(void* address) {
    ZydisDecoder decoder;
    ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

    size_t offset = 0;
    BYTE* cursor = (BYTE*)address;
    while (offset < kJumpSize) {
        ZydisDecodedInstruction instruction;
        ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
        ZyanStatus status = ZydisDecoderDecodeFull(&decoder, cursor + offset, 16,
            &instruction, operands);
        if (!ZYAN_SUCCESS(status)) return 0;
        offset += instruction.length;
    }
    return offset;
}

bool InstallInlineHook(void* targetFunc, void* hookFunc, HookHandle& outHandle, void** originalFuncOut) {
    size_t stolen = ComputeStolenLength(targetFunc);
    if (stolen == 0 || stolen > sizeof(outHandle.originalBytes)) return false;

    outHandle.targetFunc = targetFunc;
    outHandle.stolenLength = stolen;
    memcpy(outHandle.originalBytes, targetFunc, stolen);

    // Trampoline = the stolen original bytes, followed by a jump back into
    // the original function right after the part we stole.
    void* trampoline = VirtualAlloc(nullptr, stolen + kJumpSize,
        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!trampoline) return false;

    memcpy(trampoline, targetFunc, stolen);
    WriteAbsoluteJump((BYTE*)trampoline + stolen, (BYTE*)targetFunc + stolen);
    outHandle.trampoline = trampoline;

    DWORD oldProtect;
    if (!VirtualProtect(targetFunc, stolen, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        VirtualFree(trampoline, 0, MEM_RELEASE);
        return false;
    }
    memset(targetFunc, 0x90, stolen);           // NOP-pad in case jump < stolen
    WriteAbsoluteJump((BYTE*)targetFunc, hookFunc);
    VirtualProtect(targetFunc, stolen, oldProtect, &oldProtect);
    FlushInstructionCache(GetCurrentProcess(), targetFunc, stolen);

    if (originalFuncOut) *originalFuncOut = trampoline;
    return true;
}

bool RemoveInlineHook(HookHandle& handle) {
    if (!handle.targetFunc) return false;
    DWORD oldProtect;
    if (!VirtualProtect(handle.targetFunc, handle.stolenLength, PAGE_EXECUTE_READWRITE, &oldProtect))
        return false;
    memcpy(handle.targetFunc, handle.originalBytes, handle.stolenLength);
    VirtualProtect(handle.targetFunc, handle.stolenLength, oldProtect, &oldProtect);
    FlushInstructionCache(GetCurrentProcess(), handle.targetFunc, handle.stolenLength);
    if (handle.trampoline) VirtualFree(handle.trampoline, 0, MEM_RELEASE);
    handle = HookHandle{};
    return true;
}
