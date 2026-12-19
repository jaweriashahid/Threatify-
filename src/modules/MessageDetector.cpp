#include "MessageDetector.h"

#include "URLDetector.h"
#include <cctype>

namespace {
const int PHRASE_COUNT = 20;
const std::string PHRASES[PHRASE_COUNT] = {
    "account suspended", "verify your account", "bank details",
    "credit card", "claim your prize", "payment will fail",
    "send me your email", "confirm your password", "urgent action required",
    "your account has been locked", "unusual sign-in", "security alert",
    "wire transfer", "gift card", "bitcoin", "refund pending",
    "tax refund", "delivery fee", "invoice attached", "limited time offer"
};

std::string normalize(std::string value) {
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '\n' || value[i] == '\r' || value[i] == '\t')
            value[i] = ' ';
        value[i] = static_cast<char>(std::tolower(
            static_cast<unsigned char>(value[i])));
    }
    return value;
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

AnalysisResult MessageDetector::analyze(const std::string& input) const {
    AnalysisResult result;
    if (input.empty()) {
        result.succeeded = false;
        result.errorMessage = "Message is empty";
        return result;
    }

    std::string text = normalize(input);
    for (int i = 0; i < PHRASE_COUNT; ++i) {
        if (text.find(PHRASES[i]) != std::string::npos) {
            result.score += 2;
            addIndicator(result, "phrase: " + PHRASES[i]);
        }
    }

    URLDetector urlDetector;
    int highestUrlScore = 0;
    std::string highestUrlIndicators[10];
    int highestUrlIndicatorCount = 0;
    size_t position = 0;
    while (position != std::string::npos) {
        std::string link = nextLink(text, position);
        if (link.empty()) break;
        AnalysisResult url = urlDetector.analyze(link);
        if (url.succeeded && url.score > highestUrlScore) {
            highestUrlScore = url.score;
            highestUrlIndicatorCount = url.indicatorCount;
            for (int i = 0; i < url.indicatorCount; ++i)
                highestUrlIndicators[i] = url.indicators[i];
        }
    }
    result.score += highestUrlScore;
    for (int i = 0; i < highestUrlIndicatorCount; ++i)
        addIndicator(result, "URL: " + highestUrlIndicators[i]);

    result.riskLevel = assignRisk(result.score);
    return result;
}
