#include "MessageDetector.h"

#include "../core/HashMap.h"

#include "Phrases.h"
#include "URLDetector.h"
#include "UrlTools.h"
#include <cctype>

namespace {

std::string normalize(std::string value) {
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '\n' || value[i] == '\r' || value[i] == '\t')
            value[i] = ' ';
        value[i] = static_cast<char>(std::tolower(
            static_cast<unsigned char>(value[i])));
    }
    return value;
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
    std::string original = input;
    for (size_t i = 0; i < original.size(); ++i)
        if (original[i] == '\n' || original[i] == '\r' || original[i] == '\t') original[i] = ' ';
    size_t position = 0;
    HashMap seenLinks(256);          // each different link once, at most 5000
    int checked = 0;
    while (position != std::string::npos) {
        std::string link = urltools::nextLink(original, text, position);
        if (link.empty()) break;
        if (!seenLinks.insert(link, 1)) continue;
        if (++checked > 5000) {
            result.score += 4;
            addIndicator(result, "more than 5000 different links; the rest were not checked");
            break;
        }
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
