#include <windows.h>
#include <iostream>
#include <fstream>
#include <vector>
#include <iomanip>

struct MappedFile {
    std::vector<uint8_t> data;
};

static bool LoadFile(const char* path, MappedFile& out) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return false;
    std::streamsize size = f.tellg();
    f.seekg(0, std::ios::beg);
    out.data.resize((size_t)size);
    return (bool)f.read((char*)out.data.data(), size);
}

static void PrintSections(const uint8_t* base, IMAGE_NT_HEADERS* nt) {
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    std::cout << "\n  NAME       VSIZE      VADDR      RAWSIZE    RAWPTR     CHAR\n";
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        char name[9] = {0};
        memcpy(name, sec[i].Name, 8);
        std::cout << "  " << std::left << std::setw(10) << name
                  << std::hex << std::setfill('0')
                  << "0x" << std::setw(8) << sec[i].Misc.VirtualSize << " "
                  << "0x" << std::setw(8) << sec[i].VirtualAddress << " "
                  << "0x" << std::setw(8) << sec[i].SizeOfRawData << " "
                  << "0x" << std::setw(8) << sec[i].PointerToRawData << " "
                  << "0x" << sec[i].Characteristics
                  << std::dec << std::setfill(' ') << "\n";
    }
}

static void PrintImports(const uint8_t* base, IMAGE_NT_HEADERS* nt) {
    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0) return;

    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    auto rvaToOffset = [&](DWORD rva) -> DWORD {
        for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
            DWORD start = sec[i].VirtualAddress;
            DWORD end = start + sec[i].Misc.VirtualSize;
            if (rva >= start && rva < end)
                return sec[i].PointerToRawData + (rva - start);
        }
        return 0;
    };

    DWORD off = rvaToOffset(dir.VirtualAddress);
    if (!off) return;

    auto* descs = (IMAGE_IMPORT_DESCRIPTOR*)(base + off);
    std::cout << "\n  IMPORTS\n";
    while (descs->Name) {
        DWORD nameOff = rvaToOffset(descs->Name);
        if (nameOff) std::cout << "  " << (const char*)(base + nameOff) << "\n";
        descs++;
    }
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cout << "usage: pescope.exe <file.exe>\n";
        return 1;
    }

    MappedFile mf;
    if (!LoadFile(argv[1], mf)) {
        std::cout << "failed to open " << argv[1] << "\n";
        return 1;
    }

    auto* dos = (IMAGE_DOS_HEADER*)mf.data.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        std::cout << "not a valid PE\n";
        return 1;
    }

    auto* nt = (IMAGE_NT_HEADERS*)(mf.data.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        std::cout << "corrupt NT header\n";
        return 1;
    }

    bool is64 = nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;

    std::cout << "target: " << argv[1] << "\n";
    std::cout << "arch:   " << (is64 ? "x64" : "x86") << "\n";
    std::cout << "sects:  " << nt->FileHeader.NumberOfSections << "\n";
    std::cout << "entry:  0x" << std::hex << nt->OptionalHeader.AddressOfEntryPoint << std::dec << "\n";
    std::cout << "imgbas: 0x" << std::hex << nt->OptionalHeader.ImageBase << std::dec << "\n";

    PrintSections(mf.data.data(), nt);
    PrintImports(mf.data.data(), nt);

    return 0;
}
