#ifndef URL_DETECTOR_H
#define URL_DETECTOR_H

#include "DetectionModule.h"

class URLDetector : public DetectionModule {
public:
    AnalysisResult analyze(const std::string& input) const;
};

#endif
