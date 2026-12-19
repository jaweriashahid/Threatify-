#ifndef DETECTION_MODULE_H
#define DETECTION_MODULE_H

#include <string>

struct AnalysisResult {
    int score;
    std::string indicators[10];
    int indicatorCount;
    std::string riskLevel;
    bool succeeded;
    bool flagged;
    std::string errorMessage;

    AnalysisResult() : score(0), indicatorCount(0), riskLevel("Clean"),
                       succeeded(true), flagged(false) {}
};

class DetectionModule {
public:
    virtual ~DetectionModule() {}
    virtual AnalysisResult analyze(const std::string& input) const = 0;

protected:
    static std::string assignRisk(int score) {
        if (score >= 7) return "High";
        if (score >= 4) return "Medium";
        if (score >= 1) return "Low";
        return "Clean";
    }

    static bool addIndicator(AnalysisResult& result,
                             const std::string& indicator) {
        if (result.indicatorCount >= 10) return false;
        result.indicators[result.indicatorCount++] = indicator;
        return true;
    }
};

#endif
