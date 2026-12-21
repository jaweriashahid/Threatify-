#include "UrlTools.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <vector>

namespace urltools {

const std::string BRANDS[BRAND_COUNT] = {
    "paypal.com", "google.com", "facebook.com", "microsoft.com",
    "apple.com", "amazon.com", "fiverr.com", "upwork.com", "hbl.com",
    "meezanbank.com", "jazzcash.com.pk", "easypaisa.com.pk"
};

namespace {
// Real domains owned by the brands, so a brand name inside them is not a
// trick. Matches the domain itself and its subdomains.
const int ALLOW_COUNT = 45;
const std::string ALLOWLIST[ALLOW_COUNT] = {
    "apple.co", "paypal.me", "youtu.be", "amzn.to", "fb.me", "g.co",
    "amazon.co.uk", "googleapis.com", "googleusercontent.com",
    "googlevideo.com", "google.com.pk", "amazonaws.com", "amazon.in",
    "microsoftonline.com", "microsoftstore.com", "facebookmail.com",
    "paypal-community.com", "paypalobjects.com", "icloud.com",
    "fiverrcdn.com", "upwork.co", "google-analytics.com",
    "googletagmanager.com", "googleblog.com", "googlesource.com",
    "googlesyndication.com", "googleadservices.com", "microsoft365.com",
    "amazon-adsystem.com", "facebook.net", "amazon.jobs", "aboutamazon.com",
    "thinkwithgoogle.com", "withgoogle.com", "googleplex.com",
    "microsoftedge.com", "facebook.design", "paypal-status.com",
    "sharepoint.com", "github.io", "blogspot.com", "firebaseapp.com", "web.app",
    "applebank.com", "applecare.com"
};

// Brand pages on shared hosting that the brands really run.
const int OWNED_COUNT = 5;
const std::string OWNED_HOSTS[OWNED_COUNT] = {
    "microsoft.sharepoint.com", "microsoft.github.io", "facebook.github.io",
    "google.github.io", "googleblog.blogspot.com"
};

// Global brands own their name under country endings: amazon.de,
// google.co.uk, apple.com.pk. Local brands (hbl, jazzcash...) do not.
const int GLOBAL_COUNT = 6;
const char* GLOBAL_BRANDS[GLOBAL_COUNT] = {
    "google", "amazon", "apple", "microsoft", "facebook", "paypal"
};

// Hosting where anyone can make a subdomain: the domain is genuine, but a
// brand name in the customer's part (paypal-verify.s3.amazonaws.com) is not.
const int SHARED_SUFFIX_COUNT = 8;
const std::string SHARED_SUFFIXES[SHARED_SUFFIX_COUNT] = {
    "amazonaws.com", "googleusercontent.com", "googleapis.com", "sharepoint.com",
    "github.io", "blogspot.com", "firebaseapp.com", "web.app"
};

// Short names people use for a brand besides its domain label.
const int ALIAS_COUNT = 1;
const std::string ALIASES[ALIAS_COUNT] = { "meezan" };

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
    // browsers read a backslash in a web address as '/'
    std::replace(s.begin(), s.end(), '\\', '/');
    size_t slash = s.find('/');
    size_t question = s.find('?');
    size_t hash = s.find('#');
    size_t end = std::min(slash, std::min(question, hash));
    if (end != std::string::npos) s = s.substr(0, end);
    size_t at = s.rfind('@');
    hasUserInfo = at != std::string::npos;
    if (hasUserInfo) s = s.substr(at + 1);
    if (!s.empty() && s[0] == '[') {                // [::1]:8080
        size_t close = s.find(']');
        return close == std::string::npos ? s : s.substr(0, close + 1);
    }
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
    std::replace(s.begin(), s.end(), '\\', '/');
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

namespace {
bool countryDomainOfBrand(const std::string& host) {
    std::vector<std::string> labels;
    size_t start = 0;
    while (true) {
        size_t dot = host.find('.', start);
        labels.push_back(host.substr(start, dot == std::string::npos ? std::string::npos : dot - start));
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    size_t n = labels.size();
    if (n < 2 || labels[n - 1].size() != 2) return false;
    // free or often-abused country endings, and typos of .com (co, cm, om),
    // are not trusted
    const char* abused[] = {"tk", "ml", "ga", "cf", "gq", "ws", "cc", "su", "pw", "to",
                            "ly", "ru", "cn", "co", "cm", "om", "ne"};
    for (int i = 0; i < 17; ++i)
        if (labels[n - 1] == abused[i]) return false;
    std::string name = labels[n - 2];
    if (n >= 3 && (labels[n - 2] == "co" || labels[n - 2] == "com")) name = labels[n - 3];
    for (int i = 0; i < GLOBAL_COUNT; ++i)
        if (name == GLOBAL_BRANDS[i]) return true;
    return false;
}
}

bool allowlisted(const std::string& host) {
    for (int i = 0; i < OWNED_COUNT; ++i)
        if (host == OWNED_HOSTS[i] || endsWith(host, "." + OWNED_HOSTS[i])) return true;
    // Google's own .google ending (blog.google, store.google)
    if (host == "google" || endsWith(host, ".google")) return true;
    if (countryDomainOfBrand(host)) return true;
    for (int i = 0; i < SHARED_SUFFIX_COUNT; ++i)
        if (endsWith(host, "." + SHARED_SUFFIXES[i]) &&
            brandPiece(host.substr(0, host.size() - SHARED_SUFFIXES[i].size() - 1)))
            return false;
    for (int i = 0; i < ALLOW_COUNT; ++i)
        if (host == ALLOWLIST[i] || endsWith(host, "." + ALLOWLIST[i])) return true;
    return false;
}

namespace {
// Words scam domains glue to a short brand name: appleid, hblmobile.
const int GLUE_COUNT = 20;
const char* GLUE_WORDS[GLUE_COUNT] = {
    "id", "login", "signin", "verify", "secure", "support", "care", "account",
    "bank", "mobile", "online", "pay", "help", "service", "update", "billing",
    "security", "app", "web", "my"
};

bool gluedWords(const std::string& text, int wordsLeft) {
    if (text.empty()) return true;
    if (wordsLeft == 0) return false;
    for (int i = 0; i < GLUE_COUNT; ++i) {
        std::string word = GLUE_WORDS[i];
        if (text.compare(0, word.size(), word) == 0 &&
            gluedWords(text.substr(word.size()), wordsLeft - 1)) return true;
    }
    return false;
}

bool pieceNamesBrand(const std::string& piece, const std::string& label) {
    if (piece == label) return true;
    if (label.size() >= 6)
        return piece.size() > label.size() && piece.find(label) != std::string::npos;
    // short names (apple, hbl): only with scam words around them, so
    // pineapple or applebees do not match
    // (my + apple + id: words may be on both sides)
    for (size_t at = piece.find(label); at != std::string::npos; at = piece.find(label, at + 1)) {
        if (gluedWords(piece.substr(0, at), 2) &&
            gluedWords(piece.substr(at + label.size()), 2)) return true;
    }
    return false;
}

// rn looks like m and vv like w in most fonts: rnicrosoft, vvellsfargo
std::string normaliseShapes(std::string value) {
    std::string out;
    for (size_t i = 0; i < value.size(); ++i) {
        if (i + 1 < value.size() && value[i] == 'r' && value[i + 1] == 'n') { out += 'm'; ++i; }
        else if (i + 1 < value.size() && value[i] == 'v' && value[i + 1] == 'v') { out += 'w'; ++i; }
        else out += value[i];
    }
    return out;
}

bool brandPieceIn(const std::string& value);
}

// A brand name used as any part of a host that is not the brand's own:
// paypal-secure.com, appleid.apple.com.verify.cn, micros0ft-login.com.
// Brand names of 6+ letters also count inside a longer word
// (login-microsoftonline.com.ru); short ones (hbl, apple) must be a whole
// piece, so words like "pineapple" do not match.
// Each label between dots is checked twice: split at '-' (paypal-secure)
// and with the hyphens removed (pay-pal-login, jazz-cash-verify).
bool brandPiece(const std::string& host) {
    std::string value = normaliseLeet(host);
    if (brandPieceIn(value)) return true;
    std::string shapes = normaliseShapes(value);
    return shapes != value && brandPieceIn(shapes);
}

namespace {
bool brandPieceIn(const std::string& value) {
    size_t start = 0;
    while (start <= value.size()) {
        size_t end = value.find_first_of(".-", start);
        std::string piece = value.substr(start, end == std::string::npos ? std::string::npos : end - start);
        for (int i = 0; i < BRAND_COUNT; ++i)
            if (pieceNamesBrand(piece, labelOf(BRANDS[i]))) return true;
        for (int i = 0; i < ALIAS_COUNT; ++i)
            if (pieceNamesBrand(piece, ALIASES[i])) return true;
        if (end == std::string::npos) break;
        start = end + 1;
    }
    start = 0;
    while (start <= value.size()) {
        size_t end = value.find('.', start);
        std::string label = value.substr(start, end == std::string::npos ? std::string::npos : end - start);
        if (label.find('-') != std::string::npos) {
            std::string joined;
            for (size_t k = 0; k < label.size(); ++k)
                if (label[k] != '-') joined += label[k];
            for (int i = 0; i < BRAND_COUNT; ++i)
                if (pieceNamesBrand(joined, labelOf(BRANDS[i]))) return true;
            for (int i = 0; i < ALIAS_COUNT; ++i)
                if (pieceNamesBrand(joined, ALIASES[i])) return true;
        }
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return false;
}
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
    // a 3-letter brand (hbl) is one letter away from many real sites
    // (hbo.com, abl.com): only digit-for-letter tricks (hb1.com) count
    if (labelOf(closest).size() <= 3) {
        std::string glyphs = norm;                 // hbI.com, hb1.com: I and 1 look like l
        for (size_t i = 0; i < glyphs.size(); ++i)
            if (glyphs[i] == 'i') glyphs[i] = 'l';
        if (glyphs != closest) return "";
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


namespace {
// Endings a bare word.word must have to count as a link, so file names
// (invoice.pdf, readme.md) and abbreviations (e.g.) are not taken as links.
const int BARE_TLD_COUNT = 66;
const char* BARE_TLDS[BARE_TLD_COUNT] = {
    "com", "net", "org", "info", "biz", "xyz", "top", "site", "online", "live",
    "app", "io", "co", "me", "us", "uk", "pk", "in", "ru", "cn", "tk", "ml",
    "ga", "cf", "gq", "shop", "store", "link", "click", "club", "vip", "icu",
    "buzz", "cc", "ly", "ws", "pw", "su", "de", "ae", "sa", "ng", "website", "page",
    "support", "help", "cfd", "sbs", "rest", "bond", "today", "world", "best",
    "lol", "monster", "quest", "life", "fun", "space", "tech", "cloud", "digital",
    "services", "center", "pro", "mobi"
};

// Punctuation that ends a link in running text: curly quotes, dashes,
// ellipsis, guillemets, CJK and Urdu full stops, Arabic comma (UTF-8).
const int BREAK_COUNT = 13;
const char* BREAKS[BREAK_COUNT] = {
    "\xE2\x80\x9C", "\xE2\x80\x9D", "\xE2\x80\x98", "\xE2\x80\x99", "\xE2\x80\x93",
    "\xE2\x80\x94", "\xE2\x80\xA6", "\xC2\xAB", "\xC2\xBB", "\xE3\x80\x82",
    "\xDB\x94", "\xD8\x8C", "\xEF\xBC\x8C"
};

size_t breakAt(const std::string& text, size_t i) {
    for (int k = 0; k < BREAK_COUNT; ++k) {
        size_t n = std::strlen(BREAKS[k]);
        if (text.compare(i, n, BREAKS[k]) == 0) return n;
    }
    return 0;
}

bool asciiSeparator(char c) {
    return std::strchr(" \t\r\n\f<>()[]{}\"'`|", c) != 0 && c != '\0';
}

bool bareDomain(const std::string& token) {
    size_t hostEnd = token.find_first_of("/?#:");
    std::string host = token.substr(0, hostEnd);
    if (host.empty() || host.find('@') != std::string::npos) return false;
    size_t lastDot = host.rfind('.');
    if (lastDot == std::string::npos || lastDot == 0 || lastDot + 1 >= host.size()) return false;
    for (size_t i = 0; i < host.size(); ++i) {
        char c = host[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
        if (!ok) return false;
        if (c == '.' && (i == 0 || host[i - 1] == '.')) return false;
    }
    std::string tld = host.substr(lastDot + 1);
    for (int i = 0; i < BARE_TLD_COUNT; ++i)
        if (tld == BARE_TLDS[i]) return true;
    return false;
}
}

std::string nextLink(const std::string& text, const std::string& lowered, size_t& position) {
    while (position != std::string::npos && position < lowered.size()) {
        size_t start = position;
        while (start < lowered.size()) {
            size_t n = breakAt(lowered, start);
            if (n) { start += n; continue; }
            if (asciiSeparator(lowered[start])) { ++start; continue; }
            break;
        }
        if (start >= lowered.size()) break;
        size_t end = start;
        while (end < lowered.size() && !asciiSeparator(lowered[end]) && !breakAt(lowered, end)) ++end;
        position = end;
        std::string token = lowered.substr(start, end - start);
        // HTML entities glued to a link in pasted text: www.amazon.com&nbsp;
        const char* entities[] = {"&nbsp;", "&lt;", "&gt;", "&quot;", "&#"};
        for (int k = 0; k < 5; ++k) {
            size_t entity = token.find(entities[k]);
            if (entity != std::string::npos && entity > 0) {
                token.erase(entity);
                position = start + entity;
            }
        }
        // WhatsApp-style *bold* _italic_ ~strike~ around a link
        while (!token.empty() && std::string(".,;:!?_*~").find(token[token.size() - 1]) != std::string::npos)
            token.erase(token.size() - 1);
        size_t lead = 0;
        while (lead < token.size() && (token[lead] == '_' || token[lead] == '*' || token[lead] == '~')) ++lead;
        if (lead) { token = token.substr(lead); start += lead; }
        size_t offset = std::string::npos;
        size_t http = token.find("http://");
        size_t https = token.find("https://");
        if (http != std::string::npos) offset = http;
        if (https != std::string::npos && (offset == std::string::npos || https < offset)) offset = https;
        if (offset == std::string::npos) {
            size_t www = token.find("www.");
            if (www != std::string::npos &&
                (www == 0 || !(std::isalnum(static_cast<unsigned char>(token[www - 1])) ||
                               token[www - 1] == '.' || token[www - 1] == '@')))
                offset = www;
        }
        if (offset == std::string::npos) {
            // href=paypa1.com, link:paypa1.com, href=//paypa1.com,
            // href=https:paypa1.com, or the token itself
            size_t at = 0;
            size_t eq = token.find_last_of("=", token.find_first_of("/?#") == std::string::npos
                                                   ? std::string::npos : token.find_first_of("/?#"));
            if (eq != std::string::npos) at = eq + 1;
            if (token.compare(at, 6, "https:") == 0) at += 6;
            else if (token.compare(at, 5, "http:") == 0) at += 5;
            else {
                size_t colon = token.find(':', at);
                size_t slash = token.find_first_of("/?#", at);
                if (colon != std::string::npos && (slash == std::string::npos || colon < slash) &&
                    !bareDomain(token.substr(at)))
                    at = colon + 1;                       // Link:paypa1.com
            }
            while (at < token.size() && (token[at] == '/' || token[at] == '\\')) ++at;
            std::string tail = token.substr(at);
            size_t comma = tail.find(',');                 // paypa1.com,then
            if (comma != std::string::npos && tail.find_first_of("/?#") > comma) {
                token = token.substr(0, at + comma);
                tail = tail.substr(0, comma);
            }
            if (at < token.size() && bareDomain(tail)) offset = at;
        }
        if (offset == std::string::npos || offset >= token.size()) continue;
        return text.substr(start + offset, token.size() - offset);
    }
    position = std::string::npos;
    return "";
}

bool looksLikeDomain(const std::string& text) {
    return bareDomain(lower(text));
}

}
