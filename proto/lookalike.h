// Lookalike-domain check for THREATIFY's URL module.
// Pure functions only (no cin/cout) so tests can call them directly.
#ifndef LOOKALIKE_H
#define LOOKALIKE_H
#include <string>

const int BRAND_COUNT = 10;
const std::string BRANDS[BRAND_COUNT] = {
    "paypal.com", "google.com", "facebook.com", "microsoft.com", "apple.com",
    "amazon.com", "hbl.com", "meezanbank.com", "jazzcash.com.pk", "easypaisa.com.pk"};

struct LookalikeResult {
    bool flagged;
    std::string brand;   // closest trusted domain
    int distance;        // edit distance to it
};

// Classic DP edit distance, two rows so memory is O(m).
inline int editDistance(const std::string& a, const std::string& b) {
    int n = a.size(), m = b.size();
    int prev[64], cur[64];                 // domains longer than 63 chars: treat as no match
    if (m >= 64 || n >= 64) return 99;
    for (int j = 0; j <= m; j++) prev[j] = j;
    for (int i = 1; i <= n; i++) {
        cur[0] = i;
        for (int j = 1; j <= m; j++) {
            int cost = (a[i-1] == b[j-1]) ? 0 : 1;
            int best = prev[j] + 1;                         // delete
            if (cur[j-1] + 1 < best) best = cur[j-1] + 1;   // insert
            if (prev[j-1] + cost < best) best = prev[j-1] + cost; // substitute
            cur[j] = best;
        }
        for (int j = 0; j <= m; j++) prev[j] = cur[j];
    }
    return prev[m];
}

// "https://Login.PayPa1.com:443/x?y" -> "paypa1.com"-style host (lowercased, no www.)
inline std::string extractHost(const std::string& url) {
    std::string s = url;
    for (size_t i = 0; i < s.size(); i++) if (s[i] >= 'A' && s[i] <= 'Z') s[i] += 32;
    size_t p = s.find("://");
    if (p != std::string::npos) s = s.substr(p + 3);
    size_t at = s.rfind('@', s.find('/'));          // user@host trick
    if (at != std::string::npos) s = s.substr(at + 1);
    size_t end = s.find_first_of("/:?#");
    if (end != std::string::npos) s = s.substr(0, end);
    if (s.compare(0, 4, "www.") == 0) s = s.substr(4);
    return s;
}

inline bool endsWith(const std::string& s, const std::string& suf) {
    return s.size() >= suf.size() && s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
}

// Undo common digit swaps: paypa1 -> paypal, g00gle -> google
inline std::string normaliseLeet(std::string s) {
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '0') s[i] = 'o';
        else if (s[i] == '1') s[i] = 'l';
        else if (s[i] == '3') s[i] = 'e';
        else if (s[i] == '5') s[i] = 's';
    }
    return s;
}

inline LookalikeResult checkLookalike(const std::string& url) {
    LookalikeResult r = {false, "", 99};
    std::string host = extractHost(url);
    // Real brand or its own subdomain: trusted, stop here.
    for (int i = 0; i < BRAND_COUNT; i++)
        if (host == BRANDS[i] || endsWith(host, "." + BRANDS[i])) { r.brand = BRANDS[i]; r.distance = 0; return r; }
    // Brand name hidden in a subdomain: paypal.com.secure-login.ru
    for (int i = 0; i < BRAND_COUNT; i++)
        if (host.find(BRANDS[i] + ".") == 0) { r.flagged = true; r.brand = BRANDS[i]; r.distance = 0; return r; }
    std::string norm = normaliseLeet(host);
    for (int i = 0; i < BRAND_COUNT; i++) {
        int d = editDistance(norm, BRANDS[i]);
        if (norm == BRANDS[i]) d = 1;      // only differed by digit swaps
        if (d < r.distance) { r.distance = d; r.brand = BRANDS[i]; }
    }
    // Threshold scales with name length: short brands (hbl) allow 1 edit,
    // longer ones allow 2. Loop 1 showed bbc/nba/bol.com are 2 from hbl.com.
    std::string label = r.brand.substr(0, r.brand.find('.'));
    int allowed = (label.size() <= 5) ? 1 : 2;
    r.flagged = (r.distance >= 1 && r.distance <= allowed);
    return r;
}
#endif
