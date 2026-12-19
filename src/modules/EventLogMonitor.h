#ifndef EVENT_LOG_MONITOR_H
#define EVENT_LOG_MONITOR_H

#include "DetectionModule.h"

// One logon event read from the Windows Security log (4624 / 4625).
struct LogonEvent {
    long long time;          // seconds since 1970-01-01 UTC
    bool failed;             // 4625
    std::string user;
    std::string ip;          // "-" or empty for local logons
    int logonType;           // 2 keyboard, 3 network, 10 RDP, ...
    std::string status;      // failure reason code
};

// Per user+IP totals for the timeline in the app.
struct LogonGroup {
    std::string user;
    std::string ip;
    int failures;
    int successes;
    long long first;
    long long last;
    bool burst;              // 5+ failures inside 10 minutes
};

class EventLogMonitor : public DetectionModule {
public:
    // input: wevtutil /f:xml output (one <Event> after another)
    AnalysisResult analyze(const std::string& input) const;
    AnalysisResult analyze(const std::string& input, LogonGroup groups[],
                           int maxGroups, int& groupCount,
                           int& eventCount) const;

    static int parseEvents(const std::string& xml, LogonEvent events[],
                           int maxEvents);
    static long long parseSystemTime(const std::string& value);
    static std::string formatLocal(long long time);
    static std::string logonTypeName(int type);
};

#endif
