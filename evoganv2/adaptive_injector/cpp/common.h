#pragma once

#include <windows.h>
#include <winternl.h>
#include <TlHelp32.h>
#include <string>
#include <stdexcept>  // for exceptions

#ifdef INJECTOR_EXPORTS
#define INJECTOR_API __declspec(dllexport)
#else
#define INJECTOR_API __declspec(dllimport)
#endif

#define INJECT_TIMEOUT 5000

// Ensure process access flags exist
#ifndef PROCESS_ALL_ACCESS
#define PROCESS_ALL_ACCESS 0x1F0FFF
#endif

#ifndef PROCESS_CREATE_THREAD
#define PROCESS_CREATE_THREAD 0x0002
#endif

#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION 0x0008
#endif

#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE 0x0020
#endif

#ifndef PROCESS_QUERY_INFORMATION
#define PROCESS_QUERY_INFORMATION 0x0400
#endif

// Custom error codes
#ifndef ERROR_CREATE_THREAD_FAILED
#define ERROR_CREATE_THREAD_FAILED 0xE0000001
#endif

#ifndef ERROR_WRITE_FAULT
#define ERROR_WRITE_FAULT 0xE0000002
#endif

#ifndef ERROR_INTERNAL_ERROR
#define ERROR_INTERNAL_ERROR 0xE0000003
#endif

#ifndef ERROR_NO_THREAD
#define ERROR_NO_THREAD 0xE0000004
#endif

struct InjectionResult {
    BOOL success;
    DWORD errorCode;
    HANDLE hProcess;
    HANDLE hThread;
    LPVOID payloadAddress;
};

typedef NTSTATUS(WINAPI* NtQueueApcProc)(HANDLE, PVOID, PVOID, PVOID, PVOID);

namespace InjectionUtils {
    inline std::wstring StringToWString(const std::string& str) {
        if (str.empty()) return std::wstring();
        int size_needed = MultiByteToWideChar(CP_UTF8, 0, str.c_str(), (int)str.size(), NULL, 0);
        if (size_needed == 0) return std::wstring();
        std::wstring wstrTo(size_needed, 0);
        MultiByteToWideChar(CP_UTF8, 0, str.c_str(), (int)str.size(), &wstrTo[0], size_needed);
        return wstrTo;
    }

    inline HANDLE OpenTargetProcess(DWORD pid) {
        return OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | 
                          PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, FALSE, pid);
    }

    inline LPVOID AllocateMemory(HANDLE hProcess, SIZE_T size) {
        return VirtualAllocEx(hProcess, NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    }

    inline BOOL WritePayload(HANDLE hProcess, LPVOID address, LPCVOID payload, SIZE_T size) {
        SIZE_T bytesWritten;
        return WriteProcessMemory(hProcess, address, payload, size, &bytesWritten) && 
               bytesWritten == size;
    }

    inline HANDLE CreateRemoteThreadProc(HANDLE hProcess, LPVOID startAddress, LPVOID param) {
        return CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)startAddress, param, 0, NULL);
    }

    inline DWORD GetFirstThreadId(DWORD processId) {
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snapshot == INVALID_HANDLE_VALUE) return 0;

        THREADENTRY32 te;
        te.dwSize = sizeof(THREADENTRY32);

        if (!Thread32First(snapshot, &te)) {
            CloseHandle(snapshot);
            return 0;
        }

        DWORD threadId = 0;
        do {
            if (te.th32OwnerProcessID == processId) {
                threadId = te.th32ThreadID;
                break;
            }
        } while (Thread32Next(snapshot, &te));

        CloseHandle(snapshot);
        return threadId;
    }

    inline HANDLE OpenThreadById(DWORD threadId) {
        return OpenThread(THREAD_ALL_ACCESS, FALSE, threadId);
    }

    inline BOOL QueueApcToThread(HANDLE hThread, LPVOID apcRoutine, ULONG_PTR param) {
        NtQueueApcProc NtQueueApc = (NtQueueApcProc)GetProcAddress(
            GetModuleHandleA("ntdll.dll"), "NtQueueApcThread");

        if (NtQueueApc) {
            return NtQueueApc(hThread, apcRoutine, (PVOID)param, NULL, NULL) >= 0;
        }
        return QueueUserAPC((PAPCFUNC)apcRoutine, hThread, param) != 0;
    }

    inline DWORD ResumeThreadHandle(HANDLE hThread) {
        return ResumeThread(hThread);
    }

    inline void Cleanup(HANDLE hProcess, HANDLE hThread) {
        if (hThread) CloseHandle(hThread);
        if (hProcess) CloseHandle(hProcess);
    }

    inline LPVOID LoadFileToMemory(const std::string& path, PDWORD size) {
        HANDLE hFile = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE) return NULL;

        DWORD fileSize = GetFileSize(hFile, NULL);
        if (fileSize == INVALID_FILE_SIZE) {
            CloseHandle(hFile);
            return NULL;
        }

        LPVOID buffer = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, fileSize);
        if (!buffer) {
            CloseHandle(hFile);
            return NULL;
        }

        DWORD bytesRead;
        if (!ReadFile(hFile, buffer, fileSize, &bytesRead, NULL)) {
            HeapFree(GetProcessHeap(), 0, buffer);
            CloseHandle(hFile);
            return NULL;
        }

        CloseHandle(hFile);
        *size = bytesRead;
        return buffer;
    }
}