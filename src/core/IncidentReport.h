#ifndef INCIDENT_REPORT_H
#define INCIDENT_REPORT_H

#include <string>

struct IncidentReport {
    int id;
    std::string category;
    std::string description;
    std::string indicators[10];
    int indicatorCount;
    int score;
    std::string riskLevel;
    std::string dateTime;
    bool synced;
    IncidentReport* next;
};

#endif
