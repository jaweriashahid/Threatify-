#include "../src/core/Queue.h"
#include "../src/core/Stack.h"
#include "../src/core/ReportManager.h"
#include "../src/modules/LoginMonitor.h"
#include "../src/modules/MessageDetector.h"
#include "../src/modules/URLDetector.h"
#include "../src/modules/EmailDetector.h"
#include "../src/modules/EventLogMonitor.h"
#include "../src/core/HashMap.h"
#include "../src/core/Blocklist.h"
#include "../src/app/Serve.h"

#include <fstream>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <windows.h>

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

// label|text lines; rules count as a flag when the score is above 0
bool runMessageFile(const std::string& path, int minRecall, int minPrecision) {
    std::ifstream input(path.c_str());
    if (!input) {
        std::cout << "FAIL: cannot open " << path << "\n";
        ++failed;
        return false;
    }
    MessageDetector detector;
    int tp = 0, fp = 0, tn = 0, fn = 0;
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty() && line[line.size() - 1] == '\r') line.erase(line.size() - 1);
        if (line.empty() || line[0] == '#') continue;
        if (line.size() < 3 || line[1] != '|' || (line[0] != '0' && line[0] != '1')) {
            std::cout << "FAIL: malformed " << path << ": " << line << "\n";
            ++failed;
            return false;
        }
        int label = line[0] - '0';
        std::string text = line.substr(2);
        bool got = detector.analyze(text).score > 0;
        if (got && label == 1) ++tp;
        else if (got) { ++fp; std::cout << "  false alarm: " << text << "\n"; }
        else if (label == 0) ++tn;
        else { ++fn; std::cout << "  missed: " << text << "\n"; }
    }
    std::cout << path << ": TP=" << tp << " FP=" << fp
              << " TN=" << tn << " FN=" << fn << "\n";
    CHECK(tp * 100 >= minRecall * (tp + fn), path + " recall below target");
    CHECK(tp + fp == 0 || tp * 100 >= minPrecision * (tp + fp), path + " precision below target");
    return true;
}

std::string readFile(const std::string& path) {
    std::ifstream in(path.c_str(), std::ios::binary);
    std::ostringstream buffer;
    buffer << in.rdbuf();
    return buffer.str();
}

// phish_*.eml must reach Medium (score >= 4); safe_*.eml must stay below it.
void runEmailFolder(const std::string& folder) {
    WIN32_FIND_DATAA entry;
    HANDLE handle = FindFirstFileA((folder + "\\*.eml").c_str(), &entry);
    if (handle == INVALID_HANDLE_VALUE) {
        std::cout << "FAIL: no emails in " << folder << "\n";
        ++failed;
        return;
    }
    EmailDetector detector;
    int tp = 0, fp = 0, tn = 0, fn = 0;
    do {
        std::string name = entry.cFileName;
        bool phish = name.compare(0, 6, "phish_") == 0;
        AnalysisResult result = detector.analyze(readFile(folder + "\\" + name));
        bool got = result.score >= 4;
        if (got && phish) ++tp;
        else if (got) { ++fp; std::cout << "  false alarm: " << name << " (" << result.score << ")\n"; }
        else if (!phish) ++tn;
        else { ++fn; std::cout << "  missed: " << name << " (" << result.score << ")\n"; }
    } while (FindNextFileA(handle, &entry));
    FindClose(handle);
    std::cout << folder << ": TP=" << tp << " FP=" << fp << " TN=" << tn
              << " FN=" << fn << "\n";
    CHECK(fp == 0 && fn == 0, "labelled email set must be perfect");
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

    std::string ten[10] = {"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"};
    ReportManager full;
    full.addReport("Email", "ten indicators", ten, 10, 9, "High");
    CHECK(full.save("tests\\reports-test.txt"), "save report with 10 indicators");
    ReportManager fullLoaded;
    CHECK(fullLoaded.load("tests\\reports-test.txt") && fullLoaded.count() == 1 &&
          fullLoaded.head()->indicatorCount == 10, "report with 10 indicators survives load");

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

    // ---- HashMap ----
    HashMap map(4);
    CHECK(map.insert("a", 1) && !map.insert("a", 2), "hashmap insert/replace");
    int got = 0;
    CHECK(map.find("a", got) && got == 2, "hashmap find");
    CHECK(!map.contains("missing"), "hashmap absent key");
    HashMap big(16);
    for (int i = 0; i < 100000; ++i) {
        std::ostringstream key;
        key << "http://phish" << i << ".example/login";
        big.insert(key.str(), i);
    }
    bool allFound = big.size() == 100000;
    for (int i = 0; i < 100000 && allFound; i += 7) {
        std::ostringstream key;
        key << "http://phish" << i << ".example/login";
        int value = -1;
        allFound = big.find(key.str(), value) && value == i;
    }
    CHECK(allFound, "hashmap keeps 100000 keys through resizes");
    CHECK(big.loadFactor() <= 0.75, "hashmap load factor stays <= 0.75");
    bool noneFound = true;
    for (int i = 0; i < 1000; ++i) {
        std::ostringstream key;
        key << "absent-" << i;
        if (big.contains(key.str())) noneFound = false;
    }
    CHECK(noneFound, "hashmap absent keys not found");
    CHECK(big.longestChain() < 12, "hashmap chains stay short");
    CHECK(map.remove("a") && !map.contains("a"), "hashmap remove");

    // ---- Blocklist ----
    CHECK(Blocklist::normaliseUrl("HTTPS://WWW.Evil.example/Login/#x") ==
          "evil.example/Login", "blocklist normalises URL");
    Blocklist list;
    list.addUrl("http://bad-login.example/paypal/");
    list.addUrl("https://docs.google.com/forms/d/phish123");
    CHECK(list.check("https://bad-login.example/paypal") == 2, "blocklist exact match");
    CHECK(list.check("http://bad-login.example/other") == 1, "blocklist host match");
    CHECK(list.check("https://docs.google.com/forms/d/other") == 0,
          "blocklist does not flag shared hosts");
    CHECK(list.check("https://docs.google.com/forms/d/phish123") == 2,
          "blocklist exact match on shared host");
    sharedBlocklist().addUrl("http://listed-phish.example/x");
    AnalysisResult listed = url.analyze("http://listed-phish.example/x");
    CHECK(listed.score >= 8 && listed.riskLevel == "High", "URL check uses blocklist");
    sharedBlocklist().clear();

    // ---- Email ----
    CHECK(emailtools::decodeBase64("SGVsbG8gd29ybGQ=") == "Hello world", "base64 decode");
    CHECK(emailtools::decodeQuotedPrintable("caf=C3=A9 =\nok") == "caf\xC3\xA9 ok",
          "quoted-printable decode");
    CHECK(emailtools::decodeEncodedWords("=?UTF-8?B?QWNjb3VudA==?= alert") == "Account alert",
          "encoded-word subject");
    CHECK(emailtools::stripHtml("<p>Hi&nbsp;<b>you</b></p><style>x{}</style>") == "Hi you",
          "html strip");
    ParsedEmail parsed;
    EmailDetector::parse("From: \"PayPal\" <a@b.example>\r\nSubject: hi\r\n"
                         "X-Long: one\r\n two\r\n\r\nbody", parsed);
    CHECK(parsed.fromDomain == "b.example" && parsed.fromName == "PayPal",
          "email From parsing");
    CHECK(parsed.header("x-long") == "one two", "email folded header");
    CHECK(parsed.bodyText() == "body", "email body");
    EmailDetector emailDetector;
    CHECK(!emailDetector.analyze("").succeeded, "email rejects empty input");
    CHECK(emailDetector.analyze("Subject: x\n\nplain").score == 0, "plain email clean");
    std::string huge = "From: a@b.example\nSubject: big\n\n" + std::string(200000, 'x');
    CHECK(emailDetector.analyze(huge).succeeded, "200 KB email does not crash");
    runEmailFolder("tests\\data\\emails");

    // ---- Windows event log ----
    CHECK(EventLogMonitor::parseSystemTime("1970-01-02T00:00:00.000Z") == 86400,
          "event time parsing");
    EventLogMonitor events;
    LogonGroup groups[20];
    int groupCount = 0, eventCount = 0;
    AnalysisResult attack = events.analyze(readFile("tests\\data\\security_sample.xml"),
                                           groups, 20, groupCount, eventCount);
    CHECK(attack.succeeded && attack.riskLevel == "High", "event log attack is High");
    bool burst = false, spray = false, after = false, rdp = false;
    for (int i = 0; i < attack.indicatorCount; ++i) {
        if (attack.indicators[i].find("5+ failed logins") != std::string::npos) burst = true;
        if (attack.indicators[i].find("password spraying") != std::string::npos) spray = true;
        if (attack.indicators[i].find("right after") != std::string::npos) after = true;
        if (attack.indicators[i].find("remote desktop") != std::string::npos) rdp = true;
    }
    CHECK(burst && spray && after && rdp, "event log finds burst, spray, success-after, RDP");
    CHECK(eventCount == 12, "event log skips SYSTEM service logon");
    AnalysisResult quiet = events.analyze(readFile("tests\\data\\security_quiet.xml"));
    CHECK(quiet.succeeded && quiet.score <= 2, "one typo is not an attack");
    CHECK(!events.analyze("not xml").succeeded, "event log rejects non-XML");

    // ---- desktop helper protocol ----
    CHECK(serve::unescapeArgument("a\\nb\\tc\\\\d") == "a\nb\tc\\d", "serve unescape");
    std::string reply = serve::handle("7", "analyze-url", "http://paypa1.com");
    CHECK(reply.find("\"id\":\"7\"") != std::string::npos &&
          reply.find("lookalike of paypal.com") != std::string::npos, "serve analyze-url");
    CHECK(serve::handle("8", "nope", "").find("Unknown command") != std::string::npos,
          "serve unknown command");
    std::string search = serve::handle("9", "reports-load", "tests\\reports-missing.txt");
    CHECK(search.find("\"succeeded\":false") != std::string::npos, "serve missing history");

    runUrlFile("proto\\urls_labelled.txt", true);
    runUrlFile("proto\\heldout.txt", false);
    // Roman Urdu messages that were not used to choose the phrases
    runMessageFile("tests\\data\\messages_roman_urdu_heldout.txt", 75, 100);

    std::remove("tests\\reports-test.txt");
    std::cout << "\nTests: " << passed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}
