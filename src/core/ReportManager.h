#ifndef REPORT_MANAGER_H
#define REPORT_MANAGER_H

#include "IncidentReport.h"
#include "Stack.h"
#include <string>

class ReportManager {
public:
    ReportManager();
    ~ReportManager();

    int addReport(const std::string& category, const std::string& description,
                  const std::string indicators[], int indicatorCount,
                  int score, const std::string& riskLevel);
    IncidentReport* findById(int id) const;
    IncidentReport* findByKeyword(const std::string& keyword) const;
    // every report whose text contains keyword (case-insensitive);
    // fills ids[] up to max and returns how many matched
    int searchAll(const std::string& keyword, int ids[], int max) const;
    bool deleteById(int id);
    bool undoLastDelete();
    void sortByRiskThenId();
    void sortById();
    void clear();
    void printSummary() const;
    bool save(const std::string& path) const;
    bool load(const std::string& path);
    void markAllSynced();
    int count() const;
    IncidentReport* head() const;

private:
    IncidentReport* head_;
    IncidentReport* tail_;
    int nextId_;
    Stack<20> deleted_;

    static std::string escapeField(const std::string& value);
    static bool unescapeField(const std::string& value, std::string& output);
};

#endif
