#include "URLDetector.h"

#include <algorithm>

#include <cctype>
#include <cstdlib>

#include "UrlTools.h"
#include "../core/Blocklist.h"

using namespace urltools;

namespace {

// The part before '@' in the address ("paypal.com:443" in
// http://paypal.com:443@evil.com/), without a password or port.
std::string userInfoOf(const std::string& url) {
    std::string text = lower(url);
    std::replace(text.begin(), text.end(), '\\', '/');
    size_t start = text.find("://");
    start = start == std::string::npos ? 0 : start + 3;
    size_t end = text.find_first_of("/?#", start);
    if (end == std::string::npos) end = text.size();
    std::string authority = text.substr(start, end - start);
    size_t at = authority.rfind('@');
    if (at == std::string::npos) return "";
    std::string info = authority.substr(0, at);
    size_t colon = info.find(':');
    return colon == std::string::npos ? info : info.substr(0, colon);
}

bool allDigits(const std::string& text) {
    if (text.empty()) return false;
    for (size_t i = 0; i < text.size(); ++i)
        if (text[i] < '0' || text[i] > '9') return false;
    return true;
}

// 0 = a name, 1 = private network address (router, LAN), 2 = public IP.
// Also catches the integer and hex forms (http://3232235777/).
bool hexDigits(const std::string& text) {
    for (size_t i = 0; i < text.size(); ++i)
        if (!std::isxdigit(static_cast<unsigned char>(text[i]))) return false;
    return true;
}

// 0 = not an IP, 1 = private/local IP, 2 = public IP or an unusual form.
// Browsers also accept octal (010.0.0.1), hex (0x7f.1), short forms
// (8.8.2056) and one big number (3232235777); all are tricks in a link.
int ipKind(const std::string& host) {
    if (!host.empty() && (host[0] == '[' || host.find(':') != std::string::npos)) {   // IPv6
        std::string bare = host;
        if (!bare.empty() && bare[0] == '[') bare = bare.substr(1, bare.find(']') == std::string::npos ? std::string::npos : bare.find(']') - 1);
        if (bare == "::1" || bare.compare(0, 4, "fe80") == 0 || bare.compare(0, 2, "fc") == 0 ||
            bare.compare(0, 2, "fd") == 0) return 1;                       // loopback / local
        return 2;
    }
    int parts[4] = {0, 0, 0, 0};
    int count = 0;
    bool plain = true;
    size_t start = 0;
    while (true) {
        size_t dot = host.find('.', start);
        std::string piece = host.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
        if (piece.empty()) return 0;
        if (piece.size() > 2 && piece[0] == '0' && piece[1] == 'x' && hexDigits(piece.substr(2))) {
            plain = false;
        } else if (allDigits(piece)) {
            if (piece.size() > 3 || (piece.size() > 1 && piece[0] == '0')) plain = false;
        } else {
            return 0;
        }
        if (count >= 4) return 0;
        if (plain) parts[count] = std::atoi(piece.c_str());
        ++count;
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    if (!plain || count != 4) return 2;
    if (parts[0] == 10 || parts[0] == 127 || (parts[0] == 192 && parts[1] == 168) ||
        (parts[0] == 172 && parts[1] >= 16 && parts[1] <= 31) ||
        (parts[0] == 169 && parts[1] == 254)) return 1;
    return 2;
}

bool hasNonAscii(const std::string& text) {
    for (size_t i = 0; i < text.size(); ++i)
        if (static_cast<unsigned char>(text[i]) >= 0x80) return true;
    return false;
}

}  // namespace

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

    // Known-bad list first: the strongest signal there is.
    int listed = sharedBlocklist().check(input);
    if (listed == 2) {
        result.score += 8;
        addIndicator(result, "on a phishing blocklist (exact URL)");
    } else if (listed == 1) {
        result.score += 5;
        addIndicator(result, "host is on a phishing blocklist");
    }

    // http://evil.com\@paypal.com opens evil.com: the browser turns the
    // backslash into '/', so the part after it only looks like the address.
    {
        std::string text = lower(input);
        size_t start = text.find("://");
        start = start == std::string::npos ? 0 : start + 3;
        size_t end = text.find_first_of("/?#", start);
        size_t backslash = text.find('\\', start);
        // only when what follows the backslash pretends to be the address
        // (has '@' or a dot): paypal.com\login is harmless
        size_t after = backslash == std::string::npos ? backslash : text.find_first_of("/?#", backslash + 1);
        std::string rest = backslash == std::string::npos ? "" :
            text.substr(backslash + 1, after == std::string::npos ? std::string::npos : after - backslash - 1);
        if (backslash != std::string::npos && (end == std::string::npos || backslash < end) &&
            (rest.find('@') != std::string::npos || looksLikeDomain(rest))) {
            result.score += 4;
            addIndicator(result, "backslash in the address: it opens " + host);
        }
    }

    if (hasUserInfo) {
        result.score += 3;
        addIndicator(result, "userinfo in host");
        // Browsers ignore everything before '@'. When that part names a
        // brand or looks like a web address, it is there to fool the reader.
        std::string info = userInfoOf(input);
        std::string brand = brandNamedIn(info);
        if (!brand.empty() || info.find('.') != std::string::npos) {
            result.score += 3;
            addIndicator(result, "text before @ (" + info.substr(0, 60) +
                                 ") is not where the link goes; it opens " + host);
        }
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
    if (hyphens >= 3 && !allowlisted(host) && !trustedBrand(host)) {
        result.score += 1;
        addIndicator(result, "3 or more hyphens");
    }
    if (input.size() > 75) {
        result.score += 1;
        addIndicator(result, "URL longer than 75 characters");
    }
    if (host.find("xn--") != std::string::npos) {
        result.score += 4;
        addIndicator(result, "punycode host (letters from another alphabet)");
    } else if (hasNonAscii(host)) {
        result.score += 4;
        addIndicator(result, "letters from another alphabet in the address (look-alike)");
    }

    int ip = ipKind(host);
    if (ip == 2) {
        result.score += 4;
        addIndicator(result, "address is a raw IP number, not a name");
    }

    if (!trustedBrand(host) && !allowlisted(host)) {
        std::string closest = lookalikeOf(host);
        if (!closest.empty()) {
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
