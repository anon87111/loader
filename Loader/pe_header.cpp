#include "pe_header.h"

bool PEHeader::parsePE(const std::vector<BYTE>& rawDll)
{
    dos = (PIMAGE_DOS_HEADER)rawDll.data();

    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        std::cout << "[!] Invalid DOS signature" << std::endl;
        return false;
    }

    nt = (PIMAGE_NT_HEADERS)((UINT_PTR)rawDll.data() + dos->e_lfanew);

    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        std::cout << "[!] Invalid PE signature" << std::endl;
        return false;
    }

    // Check for .NET assembly before architecture check
    DWORD clrRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress;
    if (clrRva) {
        std::cout << "[!] This is a .NET assembly - native reflective loading is not supported" << std::endl;
        return false;
    }

    magic = nt->OptionalHeader.Magic;
#ifdef _M_X64
    if (magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        std::cout << "[!] PE is not 64-bit" << std::endl;
        return false;
    }
#else
    if (magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        std::cout << "[!] PE is not 32-bit" << std::endl;
        return false;
    }
#endif

    isDll = (nt->FileHeader.Characteristics & IMAGE_FILE_DLL) != 0;

    numberOfSections = nt->FileHeader.NumberOfSections;
    imageSize = nt->OptionalHeader.SizeOfImage;
    headersSize = nt->OptionalHeader.SizeOfHeaders;
    entryPoint = nt->OptionalHeader.AddressOfEntryPoint;
    preferredBase = nt->OptionalHeader.ImageBase;
    dataDir = nt->OptionalHeader.DataDirectory;
    sections = IMAGE_FIRST_SECTION(nt);

    std::cout << "[+] PE parsed successfully" << std::endl
        << "    Type:           " << (isDll ? "DLL" : "EXE") << std::endl
        << "    Image size:     0x" << std::hex << imageSize << std::endl
        << "    Entry point:    0x" << std::hex << entryPoint << std::endl
        << "    Preferred base: 0x" << std::hex << preferredBase << std::endl
        << "    Sections:       " << std::dec << numberOfSections << std::endl;

    for (int i = 0; i < numberOfSections; i++) {
        std::cout << "    [" << i << "] "
            << std::setw(8) << std::left
            << std::string((char*)sections[i].Name, strnlen((char*)sections[i].Name, 8))
            << "  VirtAddr: 0x" << std::hex << std::setfill('0') << std::setw(5) << sections[i].VirtualAddress
            << "  VirtSize: 0x" << std::setw(5) << sections[i].Misc.VirtualSize
            << "  RawSize: 0x" << std::setw(5) << sections[i].SizeOfRawData
            << "  Chars: 0x" << std::setw(8) << sections[i].Characteristics
            << std::setfill(' ') << std::endl;
    }

    std::cout << "[+] PE header parsing complete" << std::endl;
    return true;
}