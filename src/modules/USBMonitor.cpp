#include "USBMonitor.h"

#include <cctype>
#include <fstream>
#include <windows.h>

namespace {
std::string lower(std::string value) {
    for (size_t i = 0; i < value.size(); ++i)
        value[i] = static_cast<char>(std::tolower(
            static_cast<unsigned char>(value[i])));
    return value;
}

bool hasExtension(const std::string& name,
                  const std::string& extension) {
    return name.size() >= extension.size() &&
           name.compare(name.size() - extension.size(),
                        extension.size(), extension) == 0;
}

bool isExecutable(const std::string& name) {
    const char* extensions[] = {
        ".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".ps1"
    };
    for (int i = 0; i < 7; ++i)
        if (hasExtension(name, extensions[i])) return true;
    return false;
}

bool isDisguisedExtension(const std::string& name) {
    const char* extensions[] = {
        ".jpg", ".png", ".pdf", ".docx", ".txt"
    };
    for (int i = 0; i < 5; ++i)
        if (hasExtension(name, extensions[i])) return true;
    return false;
}

bool startsWithMZ(const std::string& path) {
    std::ifstream file(path.c_str(), std::ios::binary);
    if (!file) return false;
    char bytes[2] = {};
    file.read(bytes, 2);
    return file.gcount() == 2 && bytes[0] == 'M' && bytes[1] == 'Z';
}

bool hasDoubleExtension(const std::string& name) {
    size_t firstDot = name.find('.');
    if (firstDot == std::string::npos) return false;
    size_t secondDot = name.find('.', firstDot + 1);
    return secondDot != std::string::npos &&
           isExecutable(name);
}
}

AnalysisResult USBMonitor::analyze(const std::string& input) const {
    AnalysisResult result;
    DWORD attributes = GetFileAttributesA(input.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        !(attributes & FILE_ATTRIBUTE_DIRECTORY)) {
        result.succeeded = false;
        result.errorMessage = "Folder does not exist or is not a directory";
        return result;
    }

    int executableCount = 0;
    std::string pattern = input;
    if (!pattern.empty() && pattern[pattern.size() - 1] != '\\')
        pattern += '\\';
    pattern += '*';
    WIN32_FIND_DATAA entry;
    HANDLE handle = FindFirstFileA(pattern.c_str(), &entry);
    if (handle == INVALID_HANDLE_VALUE) {
        result.succeeded = false;
        result.errorMessage = "Cannot read folder";
        return result;
    }
    do {
        if (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::string name = lower(entry.cFileName);
        if (name == "autorun.inf") {
            result.score += 4;
            addIndicator(result, "autorun.inf");
        }
        if (isExecutable(name)) {
            ++executableCount;
            if (executableCount <= 3) {
                result.score += 2;
                addIndicator(result, "executable file: " + name);
            }
        }
        if (hasDoubleExtension(name)) {
            result.score += 3;
            addIndicator(result, "double extension: " + name);
        }
        std::string path = input;
        if (!path.empty() && path[path.size() - 1] != '\\') path += '\\';
        path += entry.cFileName;
        if (isDisguisedExtension(name) && startsWithMZ(path)) {
            result.score += 5;
            addIndicator(result, "disguised executable: " + name);
        }
    } while (FindNextFileA(handle, &entry));
    FindClose(handle);
    result.riskLevel = assignRisk(result.score);
    return result;
}
