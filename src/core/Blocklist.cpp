#include "Blocklist.h"

#include "../modules/UrlTools.h"
#include <fstream>
#include <windows.h>

namespace {
// Hosts shared by many unrelated users: a phishing page there must not
// flag the whole host, so only exact URLs from these are matched.
const int SHARED_COUNT = 44;
const char* SHARED_HOSTS[SHARED_COUNT] = {
    "docs.google.com", "drive.google.com", "sites.google.com", "forms.gle",
    "storage.googleapis.com", "firebasestorage.googleapis.com",
    "dropbox.com", "dl.dropboxusercontent.com", "onedrive.live.com",
    "1drv.ms", "bit.ly", "tinyurl.com", "t.co", "github.com",
    "raw.githubusercontent.com", "cdn.discordapp.com", "discord.com",
    "ipfs.io",
    // link-in-bio pages, shorteners, form and page builders
    "linktr.ee", "u.to", "sharemyhtml.com", "rb.gy", "cutt.ly", "is.gd",
    "s.id", "shorturl.at", "ow.ly", "buff.ly", "lnk.bio", "beacons.ai",
    "linkin.bio", "taplink.cc", "forms.office.com", "jotform.com",
    "form.jotform.com", "typeform.com", "notion.site", "canva.com",
    "telegra.ph", "pastebin.com", "wetransfer.com", "we.tl",
    "mediafire.com", "qrco.de"
};

bool sharedHost(const std::string& host) {
    for (int i = 0; i < SHARED_COUNT; ++i)
        if (host == SHARED_HOSTS[i]) return true;
    return false;
}

const std::string HOST_PREFIX = "host:";
}

Blocklist::Blocklist() : table_(65536), urls_(0) {}

std::string Blocklist::normaliseUrl(const std::string& url) {
    size_t first = url.find_first_not_of(" \t\r\n\"");
    if (first == std::string::npos) return "";
    size_t last = url.find_last_not_of(" \t\r\n\"");
    std::string value = url.substr(first, last - first + 1);
    size_t fragment = value.find('#');
    if (fragment != std::string::npos) value.erase(fragment);

    std::string rest = value;
    size_t scheme = rest.find("://");
    if (scheme != std::string::npos) rest = rest.substr(scheme + 3);
    size_t slash = rest.find('/');
    std::string hostPart = slash == std::string::npos ? rest : rest.substr(0, slash);
    std::string path = slash == std::string::npos ? "" : rest.substr(slash);
    std::string host = urltools::extractHost("http://" + hostPart);
    while (!path.empty() && path[path.size() - 1] == '/')
        path.erase(path.size() - 1);
    return host + path;    // scheme dropped on purpose: http and https match
}

void Blocklist::addUrl(const std::string& url) {
    std::string normal = normaliseUrl(url);
    if (normal.empty()) return;
    table_.insert(normal, 2);
    std::string host = urltools::extractHost(url);
    if (!host.empty() && !sharedHost(host) && !urltools::trustedBrand(host))
        table_.insert(HOST_PREFIX + host, 1);
    ++urls_;
}

int Blocklist::loadFile(const std::string& path) {
    std::ifstream in(path.c_str());
    if (!in) return 0;
    int count = 0;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        addUrl(line);
        ++count;
    }
    return count;
}

int Blocklist::loadFolder(const std::string& folder) {
    std::string base = folder;
    if (!base.empty() && base[base.size() - 1] != '\\' &&
        base[base.size() - 1] != '/')
        base += '\\';
    WIN32_FIND_DATAA entry;
    HANDLE handle = FindFirstFileA((base + "*.txt").c_str(), &entry);
    if (handle == INVALID_HANDLE_VALUE) return 0;
    int count = 0;
    do {
        if (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        count += loadFile(base + entry.cFileName);
    } while (FindNextFileA(handle, &entry));
    FindClose(handle);
    return count;
}

void Blocklist::clear() {
    table_.clear();
    urls_ = 0;
}

int Blocklist::check(const std::string& url) const {
    if (urls_ == 0) return 0;
    std::string normal = normaliseUrl(url);
    if (!normal.empty() && table_.contains(normal)) return 2;
    std::string host = urltools::extractHost(url);
    if (!host.empty() && table_.contains(HOST_PREFIX + host)) return 1;
    return 0;
}

Blocklist& sharedBlocklist() {
    static Blocklist instance;
    return instance;
}
