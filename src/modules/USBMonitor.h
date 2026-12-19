#ifndef USB_MONITOR_H
#define USB_MONITOR_H

#include "DetectionModule.h"

class USBMonitor : public DetectionModule {
public:
    AnalysisResult analyze(const std::string& input) const;
};

#endif
