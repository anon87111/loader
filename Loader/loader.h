#pragma once
#ifndef LOADER_H
#define LOADER_H

#include <string>
#include <intrin.h>
#include <iostream>
#include <windows.h>
#include <fstream>
#include <vector>

#include <metahost.h>
#include <mscoree.h>
#include <comdef.h>
#pragma comment(lib, "mscoree.lib")

#include <winhttp.h>
#pragma comment(lib, "winhttp.lib")

#include "peb.h"
#include "pe_header.h"
#include "net_interfaces.h"

#define FLAG_CLEAR_HEADER  0x1
#define FLAG_CLEAR_MEMORY  0x2

#define HASH_KERNEL32           0x8FECD63F
#define HASH_NTDLL              0xCEF6E822

#define HASH_VIRTUALALLOC       0x91AFCA54
#define HASH_LOADLIBRARYA       0xEC0E4E8E
#define HASH_GETPROCADDRESS     0x7C0DFCAA
#define HASH_VIRTUALPROTECT     0x7946C61B
#define HASH_FLUSHINSTRUCTIONCACHE 0x534C0AB8
#define HASH_RTLADDFUNCTIONTABLE 0x22FC1661
#define HASH_NTFLUSHINSTRUCTIONCACHE 0x534C0AB8
#define HASH_SLEEP 0xDB2D49B0

typedef LPVOID(WINAPI* fnVirtualAlloc)(LPVOID, SIZE_T, DWORD, DWORD);
typedef HMODULE(WINAPI* fnLoadLibraryA)(LPCSTR);
typedef FARPROC(WINAPI* fnGetProcAddress)(HMODULE, LPCSTR);
typedef BOOL(WINAPI* fnVirtualProtect)(LPVOID, SIZE_T, DWORD, PDWORD);
typedef BOOLEAN(WINAPI* fnRtlAddFunctionTable)(PRUNTIME_FUNCTION FunctionTable, DWORD EntryCount, DWORD64 BaseAddress);
typedef NTSTATUS(NTAPI* fnNtFlushInstructionCache)(HANDLE ProcessHandle, PVOID BaseAddress, SIZE_T Length);

static std::wstring toWideString(const std::string& str) {
    int size = MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, NULL, 0);
    std::wstring wstr(size - 1, 0);
    MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, &wstr[0], size);
    return wstr;
}


class Loader {
private:
    HMODULE hKernel32;
    HMODULE hNtdll;
    UINT_PTR relocationDelta;

    fnVirtualAlloc  pVirtualAlloc = nullptr;
    fnLoadLibraryA  pLoadLibraryA = nullptr;
    fnGetProcAddress pGetProcAddress = nullptr;
    fnVirtualProtect pVirtualProtect = nullptr;
    fnRtlAddFunctionTable pRtlAddFunctionTable = nullptr;
    fnNtFlushInstructionCache pNtFlushInstructionCache = nullptr;

    UINT_PTR getCurrentAddress();
    DWORD hashFunction(const char* name = nullptr);
    void printHash(const char* name = nullptr);

    HMODULE getModuleByHash(DWORD hash);
    FARPROC getFunctionByHash(HMODULE module, DWORD hash);
    LPVOID allocateMemory(PEHeader& pe);

    void copySections(LPVOID baseAddress, const std::vector<BYTE>& rawDll, PEHeader& pe);
    bool processRelocations(LPVOID baseAddress, PEHeader& pe);

    bool resolveImports(LPVOID baseAddress, PEHeader& pe);
    bool resolveDelayImports(LPVOID baseAddress, PEHeader& pe);

    bool processTLS(LPVOID baseAddress, PEHeader& pe);

    bool registerExceptionHandlers(LPVOID baseAddress, PEHeader& pe);

    bool setMemoryProtections(LPVOID baseAddress, PEHeader& pe);

    bool flushInstructionCache(LPVOID baseAddress, PEHeader& pe);

    bool callEntryPoint(LPVOID baseAddress, PEHeader& pe);

    FARPROC getExportedFunction(LPVOID baseAddress, PEHeader& pe, const char* funcName);

    bool cleanup(LPVOID baseAddress, PEHeader& pe, std::vector<BYTE>& rawDll, DWORD flags);

    void spoofCommandLine(const std::vector<std::string>& args);

    bool patchAmsi();

    bool isNetAssembly(const std::vector<BYTE>& rawDll);
    bool executeNetAssembly(const std::vector<BYTE>& assemblyBytes, const std::vector<std::string>& args = {});

    inline bool needsRelocation() { return relocationDelta != 0; }
public:
    Loader();

    bool readFromFile(const std::string& path, std::vector<BYTE>& buffer);
    bool readFromHTTP(const std::wstring& url, std::vector<BYTE>& buffer);
    void load(std::vector<BYTE>& bytes, const std::vector<std::string>& args = {});

};

#endif