#define INJECTOR_EXPORTS
#include "common.h"

extern "C" {
    INJECTOR_API BOOL inject_standard(DWORD targetPid, const char* payloadPath) {
        DWORD payloadSize = 0;
        LPVOID payloadBuffer = InjectionUtils::LoadFileToMemory(std::string(payloadPath), &payloadSize);
        
        if (!payloadBuffer) {
            SetLastError(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }

        HANDLE hProcess = InjectionUtils::OpenTargetProcess(targetPid);
        if (!hProcess) {
            HeapFree(GetProcessHeap(), 0, payloadBuffer);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }

        LPVOID remoteAddress = InjectionUtils::AllocateMemory(hProcess, payloadSize);
        if (!remoteAddress) {
            InjectionUtils::Cleanup(hProcess, NULL);
            HeapFree(GetProcessHeap(), 0, payloadBuffer);
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }

        if (!InjectionUtils::WritePayload(hProcess, remoteAddress, payloadBuffer, payloadSize)) {
            VirtualFreeEx(hProcess, remoteAddress, 0, MEM_RELEASE);
            InjectionUtils::Cleanup(hProcess, NULL);
            HeapFree(GetProcessHeap(), 0, payloadBuffer);
            SetLastError(ERROR_WRITE_FAULT);
            return FALSE;
        }

        HANDLE hThread = InjectionUtils::CreateRemoteThreadProc(hProcess, remoteAddress, NULL);
        
        HeapFree(GetProcessHeap(), 0, payloadBuffer);

        if (!hThread) {
            VirtualFreeEx(hProcess, remoteAddress, 0, MEM_RELEASE);
            InjectionUtils::Cleanup(hProcess, NULL);
            SetLastError(GetLastError() ? GetLastError() : ERROR_INTERNAL_ERROR);
            return FALSE;
        }

        DWORD waitResult = WaitForSingleObject(hThread, INJECT_TIMEOUT);
        
        InjectionUtils::Cleanup(hProcess, hThread);
        
        if (waitResult == WAIT_TIMEOUT) {
            SetLastError(ERROR_TIMEOUT);
            return FALSE;
        }
        
        return TRUE;
    }

    INJECTOR_API BOOL inject_standard_raw(DWORD targetPid, LPVOID payload, DWORD payloadSize) {
        if (!payload || payloadSize == 0) {
            SetLastError(ERROR_INVALID_PARAMETER);
            return FALSE;
        }

        HANDLE hProcess = InjectionUtils::OpenTargetProcess(targetPid);
        if (!hProcess) {
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }

        LPVOID remoteAddress = InjectionUtils::AllocateMemory(hProcess, payloadSize);
        if (!remoteAddress) {
            InjectionUtils::Cleanup(hProcess, NULL);
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }

        if (!InjectionUtils::WritePayload(hProcess, remoteAddress, payload, payloadSize)) {
            VirtualFreeEx(hProcess, remoteAddress, 0, MEM_RELEASE);
            InjectionUtils::Cleanup(hProcess, NULL);
            SetLastError(ERROR_WRITE_FAULT);
            return FALSE;
        }

        HANDLE hThread = InjectionUtils::CreateRemoteThreadProc(hProcess, remoteAddress, NULL);

        if (!hThread) {
            VirtualFreeEx(hProcess, remoteAddress, 0, MEM_RELEASE);
            InjectionUtils::Cleanup(hProcess, NULL);
            SetLastError(GetLastError() ? GetLastError() : ERROR_INTERNAL_ERROR);
            return FALSE;
        }

        DWORD waitResult = WaitForSingleObject(hThread, INJECT_TIMEOUT);
        
        InjectionUtils::Cleanup(hProcess, hThread);
        
        if (waitResult == WAIT_TIMEOUT) {
            SetLastError(ERROR_TIMEOUT);
            return FALSE;
        }
        
        return TRUE;
    }

    INJECTOR_API DWORD get_last_injection_error() {
        return GetLastError();
    }
}
