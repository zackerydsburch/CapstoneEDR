// module_attribution.h
#pragma once
#include <windows.h>
#include <string>

struct CallerInfo {
    bool resolved = false;       // InspectCaller ran to completion
    std::wstring modulePath;     // full path of the backing file, if any
    bool backedByFile = false;   // false => anonymous/unbacked memory (shellcode signal)
    bool signatureValid = false; // Authenticode signature check result
    std::wstring signerName;     // signer display name, if signed
};

// Given a return address (the instruction that called into us), resolves
// whether the calling code is backed by a real file on disk and, if so,
// whether that file is Authenticode-signed and by whom.
CallerInfo InspectCaller(void* codeAddress);
