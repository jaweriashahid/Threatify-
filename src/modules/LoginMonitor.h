#ifndef LOGIN_MONITOR_H
#define LOGIN_MONITOR_H

#include "DetectionModule.h"

class LoginMonitor : public DetectionModule {
public:
    AnalysisResult analyze(const std::string& input) const;
};

#endif
