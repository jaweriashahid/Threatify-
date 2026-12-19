#ifndef THREATIFY_APP_H
#define THREATIFY_APP_H

class ThreatifyApp {
public:
    void run();

private:
    void showMenu() const;
    void analyzeLogin();
    void analyzeUrl();
    void analyzeMessage();
    void analyzeUsb();
    void listReports() const;
    void deleteReport();
    void undoDelete();
    void showSummary() const;
    void cloudSync();
};

#endif
