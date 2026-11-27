// module_attribution.cpp
//
// Build: linked into read_guard.dll (see CMakeLists.txt) against
// wintrust.lib, crypt32.lib, psapi.lib.

#include "module_attribution.h"
#include <psapi.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <vector>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "psapi.lib")

// GetMappedFileNameW resolves a code address back to the device path of the
// file it's mapped from (e.g. "\Device\HarddiskVolume3\Windows\System32\
// kernel32.dll"). Returns false if the address isn't backed by any file on
// disk at all - that's the "anonymous memory" / shellcode signal this
// module exists to catch.
static bool GetBackingFilePath(void* codeAddress, std::wstring& outPath) {
    MEMORY_BASIC_INFORMATION mbi = {};
    if (VirtualQuery(codeAddress, &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT) return false;

    void* queryBase = mbi.AllocationBase ? mbi.AllocationBase : codeAddress;

    wchar_t devicePath[MAX_PATH] = {};
    DWORD len = GetMappedFileNameW(GetCurrentProcess(), queryBase, devicePath, MAX_PATH);
    if (len == 0) return false;

    // Convert the \Device\HarddiskVolumeN\... form to a plain drive-letter
    // path (e.g. C:\...) so WinVerifyTrust/CryptQueryObject can consume it.
    wchar_t driveStrings[512] = {};
    if (!GetLogicalDriveStringsW(512, driveStrings)) {
        outPath = devicePath;
        return true;
    }

    for (wchar_t* drive = driveStrings; *drive; drive += wcslen(drive) + 1) {
        wchar_t driveLetter[3] = { drive[0], L':', L'\0' };
        wchar_t deviceName[MAX_PATH] = {};
        if (QueryDosDeviceW(driveLetter, deviceName, MAX_PATH)) {
            size_t deviceLen = wcslen(deviceName);
            if (_wcsnicmp(devicePath, deviceName, deviceLen) == 0 && devicePath[deviceLen] == L'\\') {
                outPath = std::wstring(driveLetter) + (devicePath + deviceLen);
                return true;
            }
        }
    }

    // No drive mapping matched (e.g. a network path); fall back to the raw
    // device path rather than failing the whole lookup.
    outPath = devicePath;
    return true;
}

static bool VerifyAuthenticode(const std::wstring& filePath) {
    WINTRUST_FILE_INFO fileInfo = {};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = filePath.c_str();

    WINTRUST_DATA trustData = {};
    trustData.cbStruct = sizeof(trustData);
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    trustData.dwUnionChoice = WTD_CHOICE_FILE;
    trustData.pFile = &fileInfo;
    trustData.dwStateAction = WTD_STATEACTION_VERIFY;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &policy, &trustData);

    // Must release the trust provider's state regardless of the result.
    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &trustData);

    return status == ERROR_SUCCESS;
}

static bool GetSignerName(const std::wstring& filePath, std::wstring& outSigner) {
    HCERTSTORE hStore = nullptr;
    HCRYPTMSG hMsg = nullptr;
    bool ok = false;

    DWORD encoding = 0, contentType = 0, formatType = 0;
    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, filePath.c_str(),
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
        0, &encoding, &contentType, &formatType, &hStore, &hMsg, nullptr)) {
        return false;
    }

    DWORD signerInfoSize = 0;
    if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signerInfoSize)) {
        std::vector<BYTE> buffer(signerInfoSize);
        auto* signerInfo = reinterpret_cast<CMSG_SIGNER_INFO*>(buffer.data());
        if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, signerInfo, &signerInfoSize)) {
            CERT_INFO certInfo = {};
            certInfo.Issuer = signerInfo->Issuer;
            certInfo.SerialNumber = signerInfo->SerialNumber;

            PCCERT_CONTEXT certContext = CertFindCertificateInStore(hStore,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT,
                &certInfo, nullptr);
            if (certContext) {
                wchar_t name[256] = {};
                if (CertGetNameStringW(certContext, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, 256) > 1) {
                    outSigner = name;
                    ok = true;
                }
                CertFreeCertificateContext(certContext);
            }
        }
    }

    if (hMsg) CryptMsgClose(hMsg);
    if (hStore) CertCloseStore(hStore, 0);
    return ok;
}

CallerInfo InspectCaller(void* codeAddress) {
    CallerInfo info;
    info.resolved = true;

    std::wstring path;
    if (!GetBackingFilePath(codeAddress, path)) {
        info.backedByFile = false; // anonymous memory - no file backs this address
        return info;
    }

    info.backedByFile = true;
    info.modulePath = path;
    info.signatureValid = VerifyAuthenticode(path);
    if (info.signatureValid) {
        GetSignerName(path, info.signerName);
    }
    return info;
}
