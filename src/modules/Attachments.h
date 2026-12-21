#ifndef ATTACHMENTS_H
#define ATTACHMENTS_H

#include <string>

// File-name checks moved here from the old USB module and reused for
// email attachments. Names must already be lowercase.
namespace attachments {

inline bool hasExtension(const std::string& name, const std::string& extension) {
    return name.size() >= extension.size() &&
           name.compare(name.size() - extension.size(), extension.size(),
                        extension) == 0;
}

inline bool isRisky(const std::string& name) {
    const char* extensions[] = {
        ".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".html",
        ".htm", ".iso", ".img", ".lnk", ".hta", ".msi", ".jar",
        // SVG and OneNote files are used to deliver phishing pages and scripts
        ".svg", ".one", ".wsf", ".shtml", ".xhtml", ".vbe", ".jse", ".cpl",
        ".pif", ".reg", ".chm", ".mht", ".vhd", ".vhdx", ".xll", ".appx", ".msix"
    };
    for (int i = 0; i < 32; ++i)
        if (hasExtension(name, extensions[i])) return true;
    return false;
}

// invoice.pdf.exe: a harmless-looking extension followed by a risky one
inline bool hasDoubleExtension(const std::string& name) {
    if (!isRisky(name)) return false;
    size_t last = name.rfind('.');
    if (last == std::string::npos || last == 0) return false;
    size_t previous = name.rfind('.', last - 1);
    if (previous == std::string::npos) return false;
    std::string inner = name.substr(previous, last - previous);
    const char* harmless[] = {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png",
        ".txt", ".zip", ".mp4", ".ppt", ".pptx"
    };
    for (int i = 0; i < 13; ++i)
        if (inner == harmless[i]) return true;
    return false;
}

}

#endif
