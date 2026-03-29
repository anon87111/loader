#pragma once
#ifndef PE_HEADERS_H
#define PE_HEADER_H

#include <iostream>
#include <iomanip>
#include <vector>
#include <windows.h>

class PEHeader {
public:
    PIMAGE_DOS_HEADER     dos;
    PIMAGE_NT_HEADERS     nt;
    PIMAGE_SECTION_HEADER sections;
    PIMAGE_DATA_DIRECTORY dataDir;

    // Frequently accessed fields
    DWORD  imageSize;
    DWORD  headersSize;
    DWORD  entryPoint;
    UINT_PTR preferredBase;
    WORD   numberOfSections;
    WORD   magic;

    bool isDll;

    bool parsePE(const std::vector<BYTE>& rawDll);
};



#endif