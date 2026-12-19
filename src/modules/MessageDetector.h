#ifndef MESSAGE_DETECTOR_H
#define MESSAGE_DETECTOR_H

#include "DetectionModule.h"

class MessageDetector : public DetectionModule {
public:
    AnalysisResult analyze(const std::string& input) const;
};

#endif
