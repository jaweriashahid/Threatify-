#include "ThreatifyApp.h"

#include "../core/ReportManager.h"
#include "../cloud/SupabaseSync.h"
#include "../modules/LoginMonitor.h"
#include "../modules/MessageDetector.h"
#include "../modules/URLDetector.h"
#include "../modules/EmailDetector.h"
#include "../modules/EventLogMonitor.h"

#include <fstream>
#include <iostream>
#include <limits>
#include <sstream>
#include <windows.h>

namespace {
ReportManager reports;

void addReport(const std::string& category,
               const std::string& description,
               const AnalysisResult& result) {
    if (result.score <= 0) return;
    int id = reports.addReport(category, description, result.indicators,
                               result.indicatorCount, result.score,
                               result.riskLevel);
    std::cout << "Report #" << id << " added (" << result.riskLevel
              << ", score " << result.score << ").\n";
}

void printResult(const AnalysisResult& result) {
    if (!result.succeeded) {
        std::cout << "Analysis error: " << result.errorMessage << "\n";
        return;
    }
    std::cout << "Result: " << result.riskLevel << " (score "
              << result.score << ")\n";
    for (int i = 0; i < result.indicatorCount; ++i)
        std::cout << "  - " << result.indicators[i] << "\n";
    if (result.score == 0)
        std::cout << "No rule-based warning was triggered.\n";
    else
        std::cout << "This is a possible warning for review, not a verdict.\n";
}

std::string readLine(const std::string& prompt) {
    std::cout << prompt;
    std::string value;
    if (!std::getline(std::cin, value)) {
        std::cin.clear();
        return "";
    }
    return value;
}

bool readWholeFile(const std::string& path, std::string& content) {
    std::ifstream in(path.c_str(), std::ios::binary);
    if (!in) return false;
    std::ostringstream buffer;
    buffer << in.rdbuf();
    content = buffer.str();
    return true;
}

std::string readMultiline(const std::string& prompt) {
    std::cout << prompt << " (blank line finishes)\n";
    std::string all;
    while (true) {
        std::string line;
        if (!std::getline(std::cin, line)) {
            std::cin.clear();
            break;
        }
        if (line.empty()) break;
        if (!all.empty()) all += "\n";
        all += line;
    }
    return all;
}
}

void ThreatifyApp::showMenu() const {
    std::cout << "\nTHREATIFY - offline rule-based security warnings\n"
              << "1. Analyze login events\n"
              << "2. Analyze URL\n"
              << "3. Analyze message\n"
              << "4. Analyze email (.eml file)\n"
              << "5. List reports\n"
              << "6. Delete report\n"
              << "7. Undo delete\n"
              << "8. Summary\n"
              << "9. Save reports\n"
              << "10. Cloud sync\n"
              << "11. Analyze Windows logon events (XML from wevtutil)\n"
              << "0. Exit\n";
}

void ThreatifyApp::analyzeLogin() {
    LoginMonitor monitor;
    AnalysisResult result = monitor.analyze(
        readMultiline("Enter login lines as HH:MM S/F"));
    printResult(result);
    addReport("Login", "Login event sequence", result);
}

void ThreatifyApp::analyzeUrl() {
    URLDetector detector;
    std::string input = readLine("URL: ");
    AnalysisResult result = detector.analyze(input);
    printResult(result);
    addReport("URL", input, result);
}

void ThreatifyApp::analyzeMessage() {
    MessageDetector detector;
    std::string input = readMultiline("Paste message");
    AnalysisResult result = detector.analyze(input);
    printResult(result);
    addReport("Message", input, result);
}

void ThreatifyApp::analyzeEmail() {
    std::string path = readLine("Path to .eml file: ");
    std::string raw;
    if (!readWholeFile(path, raw)) {
        std::cout << "Cannot read " << path << "\n";
        return;
    }
    ParsedEmail email;
    EmailDetector::parse(raw, email);
    std::cout << "From: " << email.fromAddress << "\nSubject: "
              << email.subject << "\n";
    AnalysisResult result = EmailDetector().analyze(raw);
    printResult(result);
    addReport("Email", email.subject.empty() ? path : email.subject, result);
}

void ThreatifyApp::analyzeLoginEvents() {
    std::cout << "Export with (as administrator):\n"
              << "  wevtutil qe Security /q:\"*[System[(EventID=4624 or "
                 "EventID=4625)]]\" /f:xml /rd:true /c:500 > logons.xml\n";
    std::string path = readLine("Path to XML file: ");
    std::string xml;
    if (!readWholeFile(path, xml)) {
        std::cout << "Cannot read " << path << "\n";
        return;
    }
    AnalysisResult result = EventLogMonitor().analyze(xml);
    printResult(result);
    addReport("Login", "Windows logon events", result);
}

void ThreatifyApp::listReports() const {
    IncidentReport* report = reports.head();
    if (!report) {
        std::cout << "No reports.\n";
        return;
    }
    for (; report; report = report->next) {
        std::cout << "#" << report->id << " [" << report->riskLevel
                  << "] " << report->category << " - "
                  << report->description << "\n";
    }
}

void ThreatifyApp::deleteReport() {
    std::string input = readLine("Report ID: ");
    int id = 0;
    std::istringstream stream(input);
    if (!(stream >> id) || !reports.deleteById(id))
        std::cout << "Report not found.\n";
    else
        std::cout << "Deleted report #" << id << ".\n";
}

void ThreatifyApp::undoDelete() {
    if (reports.undoLastDelete())
        std::cout << "Last delete undone.\n";
    else
        std::cout << "Nothing to undo.\n";
}

void ThreatifyApp::showSummary() const {
    reports.printSummary();
}

void ThreatifyApp::cloudSync() {
    SupabaseSync sync;
    std::string email = readLine("Supabase email: ");
    std::string password = readLine("Password (not saved): ");
    if (!sync.signIn(email, password)) {
        std::cout << "Cloud sign-in failed. Offline mode remains available.\n";
        return;
    }
    if (!sync.sync(reports)) {
        std::cout << "Cloud sync failed. Local reports are unchanged.\n";
        return;
    }
    reports.markAllSynced();
    if (!reports.save("data\\reports.txt"))
        std::cout << "Cloud sync succeeded, but local save failed.\n";
    else
        std::cout << "Cloud sync complete.\n";
}

void ThreatifyApp::run() {
    CreateDirectoryA("data", NULL);
    reports.load("data\\reports.txt");

    while (true) {
        showMenu();
        std::string input = readLine("Choice: ");
        int choice = -1;
        std::istringstream stream(input);
        stream >> choice;
        if (choice == 0) break;
        if (choice == 1) analyzeLogin();
        else if (choice == 2) analyzeUrl();
        else if (choice == 3) analyzeMessage();
        else if (choice == 4) analyzeEmail();
        else if (choice == 5) listReports();
        else if (choice == 6) deleteReport();
        else if (choice == 7) undoDelete();
        else if (choice == 8) showSummary();
        else if (choice == 9) {
            if (reports.save("data\\reports.txt"))
                std::cout << "Reports saved.\n";
            else
                std::cout << "Could not save reports.\n";
        } else if (choice == 10) {
            cloudSync();
        } else if (choice == 11) {
            analyzeLoginEvents();
        } else {
            std::cout << "Invalid choice.\n";
        }
    }
    if (!reports.save("data\\reports.txt"))
        std::cout << "Warning: reports could not be saved.\n";
}
