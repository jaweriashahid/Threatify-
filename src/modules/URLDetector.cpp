#include "URLDetector.h"

#include "UrlTools.h"
#include "../core/Blocklist.h"

using namespace urltools;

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
