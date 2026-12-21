#include "Serve.h"

#include "Json.h"
#include "../core/Blocklist.h"
#include "../core/ReportManager.h"
#include "../modules/EmailDetector.h"
#include "../modules/EventLogMonitor.h"
#include "../modules/LoginMonitor.h"
#include "../modules/MessageDetector.h"
#include "../modules/URLDetector.h"

#include <cstdio>
#include <fcntl.h>
#include <fstream>
#include <io.h>
#include <iostream>
#include <sstream>

namespace {

ReportManager& history() {
    static ReportManager reports;
    return reports;
}

bool readFile(const std::string& path, std::string& content) {
    std::ifstream in(path.c_str(), std::ios::binary);
    if (!in) return false;
    std::ostringstream buffer;
    buffer << in.rdbuf();
    content = buffer.str();
    // UTF-16LE (with a byte order mark), e.g. a log saved from PowerShell:
    // convert to UTF-8 so names such as "José" survive
    if (content.size() >= 2 && static_cast<unsigned char>(content[0]) == 0xFF &&
        static_cast<unsigned char>(content[1]) == 0xFE) {
        std::string utf8;
        for (size_t i = 2; i + 1 < content.size(); i += 2) {
            unsigned long code = static_cast<unsigned char>(content[i]) |
                (static_cast<unsigned long>(static_cast<unsigned char>(content[i + 1])) << 8);
            if (code >= 0xD800 && code <= 0xDBFF && i + 3 < content.size()) {
                unsigned long low = static_cast<unsigned char>(content[i + 2]) |
                    (static_cast<unsigned long>(static_cast<unsigned char>(content[i + 3])) << 8);
                if (low >= 0xDC00 && low <= 0xDFFF) {
                    code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                    i += 2;
                }
            }
            if (code >= 0xD800 && code <= 0xDFFF) code = 0xFFFD;     // broken pair
            if (code < 0x80) {
                utf8 += static_cast<char>(code);
            } else if (code < 0x800) {
                utf8 += static_cast<char>(0xC0 | (code >> 6));
                utf8 += static_cast<char>(0x80 | (code & 0x3F));
            } else if (code < 0x10000) {
                utf8 += static_cast<char>(0xE0 | (code >> 12));
                utf8 += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
                utf8 += static_cast<char>(0x80 | (code & 0x3F));
            } else {
                utf8 += static_cast<char>(0xF0 | (code >> 18));
                utf8 += static_cast<char>(0x80 | ((code >> 12) & 0x3F));
                utf8 += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
                utf8 += static_cast<char>(0x80 | (code & 0x3F));
            }
        }
        content = utf8;
    }
    if (content.size() >= 3 && static_cast<unsigned char>(content[0]) == 0xEF &&
        static_cast<unsigned char>(content[1]) == 0xBB &&
        static_cast<unsigned char>(content[2]) == 0xBF)
        content = content.substr(3);
    return true;
}

std::string truncate(const std::string& value, size_t max) {
    if (value.size() <= max) return value;
    size_t cut = max;
    // do not cut a UTF-8 character in half
    while (cut > 0 && (static_cast<unsigned char>(value[cut]) & 0xC0) == 0x80) --cut;
    return value.substr(0, cut);
}

std::string error(const std::string& id, const std::string& message) {
    return "{\"id\":" + json::quote(id) + ",\"succeeded\":false,\"errorMessage\":" +
           json::quote(message) + "}";
}

std::string idList(const int ids[], int count) {
    std::ostringstream out;
    out << "[";
    for (int i = 0; i < count; ++i) out << (i ? "," : "") << ids[i];
    out << "]";
    return out.str();
}

}

namespace serve {

std::string unescapeArgument(const std::string& value) {
    std::string output;
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] != '\\' || i + 1 >= value.size()) {
            output += value[i];
            continue;
        }
        char next = value[++i];
        if (next == 'n') output += '\n';
        else if (next == 'r') output += '\r';
        else if (next == 't') output += '\t';
        else output += next;              // \\ and anything else
    }
    return output;
}

std::string handle(const std::string& id, const std::string& command,
                   const std::string& argument) {
    std::string head = "{\"id\":" + json::quote(id) + ",";

    if (command == "ping") return head + "\"succeeded\":true,\"pong\":true}";

    if (command == "analyze-url") {
        return head + json::resultFields(URLDetector().analyze(argument)) + "}";
    }
    if (command == "analyze-message") {
        return head + json::resultFields(MessageDetector().analyze(argument)) + "}";
    }
    if (command == "analyze-login") {
        return head + json::resultFields(LoginMonitor().analyze(argument)) + "}";
    }
    if (command == "analyze-email") {
        AnalysisResult result = EmailDetector().analyze(argument);
        ParsedEmail email;
        EmailDetector::parse(argument, email);
        std::ostringstream extra;
        extra << ",\"subject\":" << json::quote(truncate(email.subject, 300))
              << ",\"fromName\":" << json::quote(truncate(email.fromName, 200))
              << ",\"fromDomain\":" << json::quote(email.fromDomain)
              << ",\"bodyText\":" << json::quote(truncate(email.bodyText(), 8000))
              << ",\"attachments\":[";
        for (int i = 0; i < email.attachmentCount; ++i)
            extra << (i ? "," : "") << json::quote(email.attachments[i]);
        extra << "]";
        return head + json::resultFields(result) + extra.str() + "}";
    }
    if (command == "analyze-login-events") {
        std::string xml;
        if (!readFile(argument, xml)) return error(id, "Cannot read " + argument);
        const int maxGroups = 200;
        LogonGroup* groups = new LogonGroup[maxGroups];
        int groupCount = 0, eventCount = 0;
        AnalysisResult result = EventLogMonitor().analyze(
            xml, groups, maxGroups, groupCount, eventCount);
        std::ostringstream extra;
        extra << ",\"eventCount\":" << eventCount << ",\"groups\":[";
        for (int i = 0; i < groupCount; ++i) {
            extra << (i ? "," : "") << "{\"user\":" << json::quote(groups[i].user)
                  << ",\"ip\":" << json::quote(groups[i].ip)
                  << ",\"failures\":" << groups[i].failures
                  << ",\"successes\":" << groups[i].successes
                  << ",\"first\":" << json::quote(EventLogMonitor::formatLocal(groups[i].first))
                  << ",\"last\":" << json::quote(EventLogMonitor::formatLocal(groups[i].last))
                  << ",\"burst\":" << (groups[i].burst ? "true" : "false") << "}";
        }
        extra << "]";
        delete[] groups;
        return head + json::resultFields(result) + extra.str() + "}";
    }

    if (command == "blocklist-load") {
        Blocklist& list = sharedBlocklist();
        list.clear();
        int read = list.loadFolder(argument);
        std::ostringstream out;
        out << head << "\"succeeded\":true,\"urls\":" << read
            << ",\"keys\":" << list.table().size()
            << ",\"buckets\":" << list.table().bucketCount()
            << ",\"loadFactor\":" << list.table().loadFactor()
            << ",\"longestChain\":" << list.table().longestChain() << "}";
        return out.str();
    }
    if (command == "blocklist-check") {
        int listed = sharedBlocklist().check(argument);
        std::ostringstream out;
        out << head << "\"succeeded\":true,\"listed\":" << listed << "}";
        return out.str();
    }

    if (command == "reports-load") {
        bool ok = history().load(argument);
        std::ostringstream out;
        out << head << "\"succeeded\":" << (ok ? "true" : "false")
            << ",\"count\":" << history().count() << "}";
        return out.str();
    }
    if (command == "reports-search") {
        const int max = 5000;
        int* ids = new int[max];
        int found = history().searchAll(argument, ids, max);
        std::string list = idList(ids, found);
        delete[] ids;
        return head + "\"succeeded\":true,\"ids\":" + list + "}";
    }
    if (command == "reports-sort") {
        if (argument == "risk") history().sortByRiskThenId();
        else history().sortById();
        std::ostringstream out;
        out << head << "\"succeeded\":true,\"ids\":[";
        int i = 0;
        for (IncidentReport* p = history().head(); p; p = p->next)
            out << (i++ ? "," : "") << p->id;
        out << "]}";
        return out.str();
    }

    return error(id, "Unknown command: " + command);
}

int run() {
    _setmode(0, _O_BINARY);   // stdin: no CRLF translation
    _setmode(1, _O_BINARY);   // stdout
    std::string line;
    while (std::getline(std::cin, line)) {
        if (!line.empty() && line[line.size() - 1] == '\r') line.erase(line.size() - 1);
        if (line.empty()) continue;
        size_t first = line.find('\t');
        size_t second = first == std::string::npos ? first : line.find('\t', first + 1);
        std::string reply;
        if (second == std::string::npos) {
            reply = error(first == std::string::npos ? "" : line.substr(0, first),
                          "Request must be id<TAB>command<TAB>argument");
        } else {
            reply = handle(line.substr(0, first),
                           line.substr(first + 1, second - first - 1),
                           unescapeArgument(line.substr(second + 1)));
        }
        std::cout << reply << "\n";
        std::cout.flush();
    }
    return 0;
}

}
