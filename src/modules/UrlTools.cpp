#include "UrlTools.h"

#include <algorithm>
#include <cctype>

namespace urltools {

const std::string BRANDS[BRAND_COUNT] = {
    "paypal.com", "google.com", "facebook.com", "microsoft.com",
    "apple.com", "amazon.com", "fiverr.com", "upwork.com", "hbl.com",
    "meezanbank.com", "jazzcash.com.pk", "easypaisa.com.pk"
};

namespace {
const int ALLOW_COUNT = 8;
const std::string ALLOWLIST[ALLOW_COUNT] = {
    "apple.co", "paypal.me", "youtu.be", "amzn.to", "fb.me", "g.co",
    "amazon.co.uk", "googleapis.com"
};

bool isWordChar(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

std::string labelOf(const std::string& domain) {
    return domain.substr(0, domain.find('.'));
}
}

std::string lower(std::string value) {
    for (size_t i = 0; i < value.size(); ++i)
        value[i] = static_cast<char>(std::tolower(
            static_cast<unsigned char>(value[i])));
    return value;
}

bool endsWith(const std::string& value, const std::string& suffix) {
    return value.size() >= suffix.size() &&
           value.compare(value.size() - suffix.size(), suffix.size(),
                         suffix) == 0;
}

bool containsWholeWord(const std::string& text, const std::string& word) {
    if (word.empty()) return false;
    size_t position = 0;
    while ((position = text.find(word, position)) != std::string::npos) {
        bool left = position == 0 || !isWordChar(text[position - 1]);
        size_t end = position + word.size();
        bool right = end == text.size() || !isWordChar(text[end]);
        if (left && right) return true;
        position = end;
    }
    return false;
}

std::string extractHost(const std::string& url, bool& hasUserInfo) {
    std::string s = lower(url);
    size_t first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) { hasUserInfo = false; return ""; }
    s = s.substr(first);
    size_t scheme = s.find("://");
    if (scheme != std::string::npos) s = s.substr(scheme + 3);
    size_t slash = s.find('/');
    size_t question = s.find('?');
    size_t hash = s.find('#');
    size_t end = std::min(slash, std::min(question, hash));
    if (end != std::string::npos) s = s.substr(0, end);
    size_t at = s.rfind('@');
    hasUserInfo = at != std::string::npos;
    if (hasUserInfo) s = s.substr(at + 1);
    size_t port = s.find(':');
    if (port != std::string::npos) s = s.substr(0, port);
    if (s.compare(0, 4, "www.") == 0) s = s.substr(4);
    while (!s.empty() && (s[s.size() - 1] == '.' || s[s.size() - 1] == ' '))
        s.erase(s.size() - 1);
    return s;
}

std::string extractHost(const std::string& url) {
    bool ignored = false;
    return extractHost(url, ignored);
}

std::string extractPath(const std::string& url) {
    std::string s = lower(url);
    size_t scheme = s.find("://");
    if (scheme != std::string::npos) s = s.substr(scheme + 3);
    size_t slash = s.find('/');
    if (slash == std::string::npos) return "";
    return s.substr(slash);
}

int editDistance(const std::string& a, const std::string& b) {
    if (a.size() >= 64 || b.size() >= 64) return 99;
    int prev[64], cur[64];
    for (int j = 0; j <= static_cast<int>(b.size()); ++j) prev[j] = j;
    for (int i = 1; i <= static_cast<int>(a.size()); ++i) {
        cur[0] = i;
        for (int j = 1; j <= static_cast<int>(b.size()); ++j) {
            int cost = a[i - 1] == b[j - 1] ? 0 : 1;
            int best = prev[j] + 1;
            if (cur[j - 1] + 1 < best) best = cur[j - 1] + 1;
            if (prev[j - 1] + cost < best) best = prev[j - 1] + cost;
            cur[j] = best;
        }
        for (int j = 0; j <= static_cast<int>(b.size()); ++j)
            prev[j] = cur[j];
    }
    return prev[b.size()];
}

std::string normaliseLeet(std::string value) {
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '0') value[i] = 'o';
        else if (value[i] == '1') value[i] = 'l';
        else if (value[i] == '3') value[i] = 'e';
        else if (value[i] == '5') value[i] = 's';
    }
    return value;
}

bool trustedBrand(const std::string& host) {
    for (int i = 0; i < BRAND_COUNT; ++i)
        if (host == BRANDS[i] || endsWith(host, "." + BRANDS[i]))
            return true;
    return false;
}

bool allowlisted(const std::string& host) {
    for (int i = 0; i < ALLOW_COUNT; ++i)
        if (host == ALLOWLIST[i]) return true;
    return false;
}

bool brandPiece(const std::string& host) {
    std::string first = host.substr(0, host.find('.'));
    size_t start = 0;
    while (start <= first.size()) {
        size_t dash = first.find('-', start);
        std::string piece = first.substr(start, dash - start);
        for (int i = 0; i < BRAND_COUNT; ++i)
            if (piece == labelOf(BRANDS[i])) return true;
        if (dash == std::string::npos) break;
        start = dash + 1;
    }
    return false;
}

std::string lookalikeOf(const std::string& host) {
    if (host.empty() || trustedBrand(host) || allowlisted(host)) return "";
    std::string norm = normaliseLeet(host);
    int closestDistance = 99;
    std::string closest;
    for (int i = 0; i < BRAND_COUNT; ++i) {
        int distance = editDistance(norm, BRANDS[i]);
        if (norm == BRANDS[i]) distance = 1;
        if (distance < closestDistance) {
            closestDistance = distance;
            closest = BRANDS[i];
        }
    }
    int allowed = labelOf(closest).size() <= 5 ? 1 : 2;
    if (closestDistance >= 1 && closestDistance <= allowed) return closest;
    return "";
}

bool sameSite(const std::string& a, const std::string& b) {
    if (a.empty() || b.empty()) return false;
    return a == b || endsWith(a, "." + b) || endsWith(b, "." + a);
}

std::string brandNamedIn(const std::string& text) {
    std::string value = lower(text);
    for (int i = 0; i < BRAND_COUNT; ++i) {
        std::string label = labelOf(BRANDS[i]);
        if (containsWholeWord(value, label)) return label;
    }
    if (containsWholeWord(value, "meezan")) return "meezanbank";
    return "";
}

std::string brandDomain(const std::string& label) {
    for (int i = 0; i < BRAND_COUNT; ++i)
        if (labelOf(BRANDS[i]) == label) return BRANDS[i];
    return "";
}


std::string nextLink(const std::string& text, size_t& position) {
    size_t http = text.find("http://", position);
    size_t https = text.find("https://", position);
    size_t www = text.find("www.", position);
    size_t start = http;
    if (https != std::string::npos && (start == std::string::npos ||
                                       https < start)) start = https;
    if (www != std::string::npos && (start == std::string::npos ||
                                     www < start)) start = www;
    if (start == std::string::npos) {
        position = std::string::npos;
        return "";
    }
    size_t end = text.find_first_of(" \t\r\n<>)\"", start);
    if (end == std::string::npos) end = text.size();
    position = end;
    std::string link = text.substr(start, end - start);
    while (!link.empty() && (link[link.size() - 1] == '.' ||
                             link[link.size() - 1] == ',' ||
                             link[link.size() - 1] == ';' ||
                             link[link.size() - 1] == ':'))
        link.erase(link.size() - 1);
    return link;
}

}
