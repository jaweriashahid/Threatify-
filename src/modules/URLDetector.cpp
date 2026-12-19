#include "URLDetector.h"

#include <algorithm>
#include <cctype>

namespace {
const int BRAND_COUNT = 12;
const std::string BRANDS[BRAND_COUNT] = {
    "paypal.com", "google.com", "facebook.com", "microsoft.com",
    "apple.com", "amazon.com", "fiverr.com", "upwork.com", "hbl.com",
    "meezanbank.com", "jazzcash.com.pk", "easypaisa.com.pk"
};

const int ALLOW_COUNT = 9;
const std::string ALLOWLIST[ALLOW_COUNT] = {
    "apple.co", "paypal.me", "youtu.be", "amzn.to", "fb.me", "g.co",
    "amazon.co.uk", "googleapis.com"
};

std::string lower(std::string value) {
    for (size_t i = 0; i < value.size(); ++i)
        value[i] = static_cast<char>(std::tolower(
            static_cast<unsigned char>(value[i])));
    return value;
}

bool endsWith(const std::string& value, const std::string& suffix) {
    return value.size() >= suffix.size() &&
           value.compare(value.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool isWordChar(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

bool containsWholeWord(const std::string& text, const std::string& word) {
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
    if (!s.empty() && s[s.size() - 1] == '.') s.erase(s.size() - 1);
    return s;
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
            if (prev[j - 1] + cost < best)
                best = prev[j - 1] + cost;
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
    size_t dot = host.find('.');
    std::string first = host.substr(0, dot);
    size_t start = 0;
    while (start <= first.size()) {
        size_t dash = first.find('-', start);
        std::string piece = first.substr(start, dash - start);
        for (int i = 0; i < BRAND_COUNT; ++i) {
            std::string brandLabel = BRANDS[i].substr(0, BRANDS[i].find('.'));
            if (piece == brandLabel) return true;
        }
        if (dash == std::string::npos) break;
        start = dash + 1;
    }
    return false;
}
}

AnalysisResult URLDetector::analyze(const std::string& input) const {
    AnalysisResult result;
    if (input.empty()) {
        result.succeeded = false;
        result.errorMessage = "URL is empty";
        return result;
    }

    bool hasUserInfo = false;
    std::string host = extractHost(input, hasUserInfo);
    std::string path = extractPath(input);
    if (host.empty()) {
        result.succeeded = false;
        result.errorMessage = "URL has no host";
        return result;
    }

    if (hasUserInfo) {
        result.score += 3;
        addIndicator(result, "userinfo in host");
    }

    const char* keywords[] = {"verify", "password", "account", "prize", "urgent"};
    for (int i = 0; i < 5; ++i) {
        if (containsWholeWord(host + path, keywords[i])) {
            result.score += 1;
            addIndicator(result, std::string("suspicious word: ") + keywords[i]);
        }
    }

    int hyphens = 0;
    for (size_t i = 0; i < host.size(); ++i)
        if (host[i] == '-') ++hyphens;
    if (hyphens >= 3) {
        result.score += 1;
        addIndicator(result, "3 or more hyphens");
    }
    if (input.size() > 75) {
        result.score += 1;
        addIndicator(result, "URL longer than 75 characters");
    }
    if (host.find("xn--") != std::string::npos) {
        result.score += 3;
        addIndicator(result, "punycode host");
    }

    if (!trustedBrand(host) && !allowlisted(host)) {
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
        std::string label = closest.substr(0, closest.find('.'));
        int allowed = label.size() <= 5 ? 1 : 2;
        if (closestDistance >= 1 && closestDistance <= allowed) {
            result.score += 5;
            addIndicator(result, "lookalike of " + closest);
        }
        if (brandPiece(host)) {
            result.score += 5;
            addIndicator(result, "brand name inside another domain");
        }
    }

    result.riskLevel = assignRisk(result.score);
    result.flagged = result.score > 0;
    return result;
}
