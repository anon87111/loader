#pragma once
#ifndef PEB_H
#define PEB_H

#include <intrin.h>
#include <windows.h>

// Manual PEB/Ldr structure definitions
struct MY_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
};

struct MY_LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID      DllBase;
    PVOID      EntryPoint;
    ULONG      SizeOfImage;
    MY_UNICODE_STRING FullDllName;
    MY_UNICODE_STRING BaseDllName;
};

struct MY_PEB_LDR_DATA {
    ULONG      Length;
    BOOLEAN    Initialized;
    HANDLE     SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
};

struct MY_RTL_USER_PROCESS_PARAMETERS {
    BYTE  Reserved1[16];
    PVOID Reserved2[10];
    MY_UNICODE_STRING ImagePathName;
    MY_UNICODE_STRING CommandLine;
};

struct MY_PEB {
    BOOLEAN InheritedAddressSpace;
    BOOLEAN ReadImageFileExecOptions;
    BOOLEAN BeingDebugged;
    BYTE    Reserved;
#ifdef _M_X64
    BYTE    Padding[4];
#endif
    HANDLE  Mutant;
    PVOID   ImageBaseAddress;
    MY_PEB_LDR_DATA* Ldr;
    MY_RTL_USER_PROCESS_PARAMETERS* ProcessParameters;
};

#endif