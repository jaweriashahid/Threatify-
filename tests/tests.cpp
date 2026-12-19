#include "../src/core/Queue.h"
#include "../src/core/Stack.h"
#include "../src/core/ReportManager.h"
#include "../src/modules/LoginMonitor.h"
#include "../src/modules/MessageDetector.h"
#include "../src/modules/URLDetector.h"
#include "../src/modules/USBMonitor.h"

#include <fstream>
#include <cstdio>
#include <iostream>
#include <sstream>

int passed = 0;
int failed = 0;

#define CHECK(condition, message) do { \
    if (condition) ++passed; \
    else { ++failed; std::cout << "FAIL: " << message << "\n"; } \
} while (0)

bool runUrlFile(const std::string& path, bool requirePerfect) {
    std::ifstream input(path.c_str());
    if (!input) {
        std::cout << "FAIL: cannot open " << path << "\n";
        ++failed;
        return false;
    }
    URLDetector detector;
    int tp = 0, fp = 0, tn = 0, fn = 0;
    std::string line;
    int lineNumber = 0;
    while (std::getline(input, line)) {
        ++lineNumber;
        if (line.empty() || line[0] == '#') continue;
        std::istringstream fields(line);
        int label = -1;
        std::string url;
        if (!(fields >> label >> url) || (label != 0 && label != 1)) {
            std::cout << "FAIL: malformed " << path << ":" << lineNumber << "\n";
            ++failed;
            return false;
        }
        bool got = detector.analyze(url).flagged;
        if (got && label == 1) ++tp;
        else if (got) { ++fp; std::cout << "  false alarm: " << url << "\n"; }
        else if (label == 0) ++tn;
        else { ++fn; std::cout << "  missed: " << url << "\n"; }
    }
    std::cout << path << ": TP=" << tp << " FP=" << fp
              << " TN=" << tn << " FN=" << fn << "\n";
    if (requirePerfect) {
        CHECK(fp == 0 && fn == 0, "tuned URL set must be perfect");
    } else {
        CHECK(tp * 100 >= 75 * (tp + fn),
              "held-out URL recall must be at least 75%");
        CHECK(tp * 100 >= 75 * (tp + fp),
              "held-out URL precision must be at least 75%");
    }
    return true;
}

int main() {
    Queue<4> queue;
    CHECK(queue.empty(), "queue starts empty");
    CHECK(queue.push(1) && queue.push(2), "queue push");
    int value = 0;
    CHECK(queue.peek(value) && value == 1, "queue peek");
    CHECK(queue.pop(value) && value == 1, "queue pop");
    CHECK(queue.push(3) && queue.push(4) && queue.push(5), "queue wrap");
    CHECK(queue.full(), "queue full");
    CHECK(!queue.push(6), "queue rejects overflow");

    Stack<4> stack;
    IncidentReport report;
    report.id = 7;
    report.next = 0;
    CHECK(stack.push(report), "stack push");
    IncidentReport popped;
    CHECK(stack.pop(popped) && popped.id == 7, "stack pop");

    LoginMonitor login;
    AnalysisResult loginResult =
        login.analyze("00:00 F\n00:01 F\n00:02 F\n00:03 F\n00:04 F");
    CHECK(loginResult.score >= 6, "login sliding window");
    loginResult = login.analyze("01:00 F\n01:01 F\n01:02 F\n01:03 S");
    CHECK(loginResult.score >= 5, "login success after failures");
    loginResult = login.analyze("24:00 F");
    CHECK(!loginResult.succeeded, "login rejects invalid hour");
    loginResult = login.analyze("23:59 F\n23:59 F\n23:59 F\n23:59 F\n00:01 F");
    CHECK(loginResult.score >= 6, "login handles midnight rollover");

    URLDetector url;
    CHECK(url.analyze("http://paypa1.com").flagged,
          "URL catches leetspeak");
    CHECK(url.analyze("http://paypal-secure-login.com").flagged,
          "URL catches brand piece");
    CHECK(!url.analyze("https://apple.co/xyz").flagged,
          "URL allowlists apple.co");
    CHECK(!url.analyze("https://accounts.google.com").flagged,
          "URL trusts brand subdomain");

    MessageDetector message;
    AnalysisResult messageResult =
        message.analyze("Urgent action required: verify your account at "
                        "http://fiverr-orders-payment.pro");
    CHECK(messageResult.score >= 9, "message combines phrase and URL");

    ReportManager manager;
    std::string indicators[2] = {"one", "two"};
    int id = manager.addReport("URL", "test", indicators, 2, 7, "High");
    CHECK(id == 1 && manager.count() == 1, "report add");
    CHECK(manager.findById(1) != 0, "report linear search");
    CHECK(manager.findByKeyword("two") != 0, "report keyword search");
    CHECK(manager.deleteById(1) && manager.count() == 0,
          "report delete");
    CHECK(manager.undoLastDelete() && manager.count() == 1,
          "report undo");
    CHECK(manager.save("tests\\reports-test.txt"), "report save");
    ReportManager loaded;
    CHECK(loaded.load("tests\\reports-test.txt"), "report load");
    CHECK(loaded.count() == 1 && loaded.findById(1) != 0,
          "report round trip");

    ReportManager sorted;
    std::string lowIndicators[1] = {"low"};
    sorted.addReport("Test", "low", lowIndicators, 1, 1, "Low");
    sorted.addReport("Test", "high", lowIndicators, 1, 8, "High");
    sorted.addReport("Test", "medium", lowIndicators, 1, 5, "Medium");
    sorted.sortByRiskThenId();
    CHECK(sorted.head() && sorted.head()->riskLevel == "High",
          "bubble sort risk");

    ReportManager stress;
    for (int i = 0; i < 1000; ++i)
        stress.addReport("Test", "stress", indicators, 1, 1, "Low");
    CHECK(stress.count() == 1000, "1000 report add");
    for (int i = 1; i <= 1000; ++i)
        CHECK(stress.deleteById(i), "delete 1000 reports");

    USBMonitor usb;
    CHECK(usb.analyze("tests\\fixtures\\usb_sample").score >= 12,
          "USB fixture detection");
    CHECK(!usb.analyze("tests\\fixtures\\missing").succeeded,
          "USB rejects missing folder");

    runUrlFile("proto\\urls_labelled.txt", true);
    runUrlFile("proto\\heldout.txt", false);

    std::remove("tests\\reports-test.txt");
    std::cout << "\nTests: " << passed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}
