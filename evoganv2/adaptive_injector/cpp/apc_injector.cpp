#define INJECTOR_EXPORTS
#include "common.h"

extern "C" {
    INJECTOR_API BOOL inject_apc(DWORD targetPid, const char* payloadPath) {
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

        HeapFree(GetProcessHeap(), 0, payloadBuffer);

        DWORD threadId = InjectionUtils::GetFirstThreadId(targetPid);
        if (!threadId) {
            VirtualFreeEx(hProcess, remoteAddress, 0, MEM_RELEASE);
            InjectionUtils::Cleanup(hProcess, NULL);
            SetLastError(ERROR_NO_THREAD);
            return FALSE;
        }

        HANDLE hThread = InjectionUtils::OpenThreadById(threadId);
        if (!hThread) {
            VirtualFreeEx(hProcess, remoteAddress, 0, MEM_RELEASE);
            InjectionUtils::Cleanup(hProcess, NULL);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }

        BOOL queued = InjectionUtils::QueueApcToThread(hThread, remoteAddress, 0);
        if (!queued) {
            CloseHandle(hThread);
            VirtualFreeEx(hProcess, remoteAddress, 0, MEM_RELEASE);
            InjectionUtils::Cleanup(hProcess, NULL);
            SetLastError(ERROR_INTERNAL_ERROR);
            return FALSE;
        }

        CloseHandle(hThread);
        InjectionUtils::Cleanup(hProcess, NULL);
        
        return TRUE;
    }

    INJECTOR_API BOOL inject_apc_raw(DWORD targetPid, LPVOID payload, DWORD payloadSize) {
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

        DWORD threadId = InjectionUtils::GetFirstThreadId(targetPid);
        if (!threadId) {
            VirtualFreeEx(hProcess, remoteAddress, 0, MEM_RELEASE);
            InjectionUtils::Cleanup(hProcess, NULL);
            SetLastError(ERROR_NO_THREAD);
            return FALSE;
        }

        HANDLE hThread = InjectionUtils::OpenThreadById(threadId);
        if (!hThread) {
            VirtualFreeEx(hProcess, remoteAddress, 0, MEM_RELEASE);
            InjectionUtils::Cleanup(hProcess, NULL);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }

        BOOL queued = InjectionUtils::QueueApcToThread(hThread, remoteAddress, 0);
        if (!queued) {
            CloseHandle(hThread);
            VirtualFreeEx(hProcess, remoteAddress, 0, MEM_RELEASE);
            InjectionUtils::Cleanup(hProcess, NULL);
            SetLastError(ERROR_INTERNAL_ERROR);
            return FALSE;
        }

        CloseHandle(hThread);
        InjectionUtils::Cleanup(hProcess, NULL);
        
        return TRUE;
    }

    INJECTOR_API BOOL inject_apc_alertable(DWORD targetPid, const char* payloadPath, DWORD waitMs) {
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

        HeapFree(GetProcessHeap(), 0, payloadBuffer);

        DWORD threadId = InjectionUtils::GetFirstThreadId(targetPid);
        if (!threadId) {
            VirtualFreeEx(hProcess, remoteAddress, 0, MEM_RELEASE);
            InjectionUtils::Cleanup(hProcess, NULL);
            SetLastError(ERROR_NO_THREAD);
            return FALSE;
        }

        HANDLE hThread = InjectionUtils::OpenThreadById(threadId);
        if (!hThread) {
            VirtualFreeEx(hProcess, remoteAddress, 0, MEM_RELEASE);
            InjectionUtils::Cleanup(hProcess, NULL);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }

        BOOL queued = InjectionUtils::QueueApcToThread(hThread, remoteAddress, 0);
        if (!queued) {
            CloseHandle(hThread);
            VirtualFreeEx(hProcess, remoteAddress, 0, MEM_RELEASE);
            InjectionUtils::Cleanup(hProcess, NULL);
            SetLastError(ERROR_INTERNAL_ERROR);
            return FALSE;
        }

        CloseHandle(hThread);
        InjectionUtils::Cleanup(hProcess, NULL);
        
        return TRUE;
    }

    INJECTOR_API DWORD get_last_apc_error() {
        return GetLastError();
    }
}
