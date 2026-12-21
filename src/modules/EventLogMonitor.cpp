#include "EventLogMonitor.h"

#include "../core/HashMap.h"
#include "../core/Queue.h"

#include <ctime>
#include <sstream>

namespace {

const int MAX_EVENTS = 5000;
const int MAX_GROUPS = 512;
const int MAX_IPS = 256;
const int MAX_NAMES_PER_IP = 16;
const int WINDOW_SECONDS = 600;     // 10 minutes
const int BURST_FAILURES = 5;
const int SPRAY_USERS = 5;

// Text between <tag ...> and </tag> inside an event, or "".
std::string elementText(const std::string& xml, const std::string& tag) {
    size_t start = xml.find("<" + tag);
    if (start == std::string::npos) return "";
    size_t close = xml.find('>', start);
    if (close == std::string::npos) return "";
    if (xml[close - 1] == '/') return "";
    size_t end = xml.find("</" + tag + ">", close);
    if (end == std::string::npos) return "";
    return xml.substr(close + 1, end - close - 1);
}

// Value of attribute name='x' or name="x" after position.
std::string attribute(const std::string& xml, size_t from,
                      const std::string& name) {
    size_t at = xml.find(name + "=", from);
    if (at == std::string::npos) return "";
    size_t start = at + name.size() + 1;
    if (start >= xml.size()) return "";
    char quote = xml[start];
    if (quote != '\'' && quote != '"') return "";
    size_t end = xml.find(quote, start + 1);
    if (end == std::string::npos) return "";
    return xml.substr(start + 1, end - start - 1);
}

// <Data Name='TargetUserName'>bob</Data>
std::string dataValue(const std::string& xml, const std::string& name) {
    std::string single = "<Data Name='" + name + "'>";
    std::string dbl = "<Data Name=\"" + name + "\">";
    size_t start = xml.find(single);
    size_t length = single.size();
    if (start == std::string::npos) {
        start = xml.find(dbl);
        length = dbl.size();
    }
    if (start == std::string::npos) return "";
    size_t end = xml.find("</Data>", start);
    if (end == std::string::npos) return "";
    return xml.substr(start + length, end - start - length);
}

int toInt(const std::string& value) {
    int number = 0;
    std::istringstream(value) >> number;
    return number;
}

// days since 1970-01-01 for a civil date (Howard Hinnant's algorithm)
long long daysFromCivil(int y, int m, int d) {
    y -= m <= 2;
    long long era = (y >= 0 ? y : y - 399) / 400;
    long long yoe = y - era * 400;
    long long doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    long long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

bool isServiceAccount(const std::string& user) {
    if (user.empty() || user == "-") return true;
    if (user[user.size() - 1] == '$') return true;          // computer accounts
    std::string upper = user;
    for (size_t i = 0; i < upper.size(); ++i)
        if (upper[i] >= 'a' && upper[i] <= 'z') upper[i] = static_cast<char>(upper[i] - 32);
    return upper == "SYSTEM" || upper == "LOCAL SERVICE" ||
           upper == "NETWORK SERVICE" || upper == "ANONYMOUS LOGON" ||
           upper.compare(0, 4, "DWM-") == 0 || upper.compare(0, 5, "UMFD-") == 0;
}

bool isLocalIp(const std::string& ip) {
    return ip.empty() || ip == "-" || ip == "::1" || ip.compare(0, 4, "127.") == 0;
}

// Interactive kinds of logon that a person makes (not services).
bool personLogon(int type) {
    return type == 2 || type == 3 || type == 7 || type == 10 || type == 11;
}

struct GroupState {
    Queue<64> window;         // failure times inside the last 10 minutes
    bool burstAdded;
};

struct IpState {
    std::string ip;
    std::string names[MAX_NAMES_PER_IP];
    int nameCount;
    int failureStreak;
    bool remoteFailureAdded;
    bool successAfterAdded;
    bool sprayAdded;
};

int localHour(long long time) {
    std::time_t t = static_cast<std::time_t>(time);
    std::tm* local = std::localtime(&t);
    return local ? local->tm_hour : -1;
}

}

long long EventLogMonitor::parseSystemTime(const std::string& value) {
    // 2026-12-20T01:02:03.1234567Z
    if (value.size() < 19) return -1;
    int y = toInt(value.substr(0, 4)), mo = toInt(value.substr(5, 2)),
        d = toInt(value.substr(8, 2)), h = toInt(value.substr(11, 2)),
        mi = toInt(value.substr(14, 2)), s = toInt(value.substr(17, 2));
    if (y < 1970 || mo < 1 || mo > 12 || d < 1 || d > 31) return -1;
    return daysFromCivil(y, mo, d) * 86400LL + h * 3600LL + mi * 60LL + s;
}

std::string EventLogMonitor::formatLocal(long long time) {
    std::time_t t = static_cast<std::time_t>(time);
    std::tm* local = std::localtime(&t);
    if (!local) return "";
    char buffer[32] = {};
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", local);
    return buffer;
}

std::string EventLogMonitor::logonTypeName(int type) {
    switch (type) {
    case 2: return "at the keyboard";
    case 3: return "network";
    case 7: return "unlock";
    case 10: return "remote desktop";
    case 11: return "cached";
    default: {
        std::ostringstream out;
        out << "type " << type;
        return out.str();
    }
    }
}

int EventLogMonitor::parseEvents(const std::string& xml, LogonEvent events[],
                                 int maxEvents) {
    int count = 0;
    size_t position = 0;
    while (count < maxEvents) {
        size_t start = xml.find("<Event", position);
        if (start == std::string::npos) break;
        // skip <EventID>, <EventData>, <EventRecordID> ...
        char after = start + 6 < xml.size() ? xml[start + 6] : '\0';
        if (after != ' ' && after != '>') { position = start + 6; continue; }
        size_t end = xml.find("</Event>", start);
        if (end == std::string::npos) break;
        std::string event = xml.substr(start, end - start);
        position = end + 8;

        int id = toInt(elementText(event, "EventID"));
        if (id != 4624 && id != 4625) continue;
        size_t created = event.find("<TimeCreated");
        if (created == std::string::npos) continue;
        long long time = parseSystemTime(attribute(event, created, "SystemTime"));
        if (time < 0) continue;

        LogonEvent& e = events[count];
        e.time = time;
        e.failed = id == 4625;
        e.user = dataValue(event, "TargetUserName");
        e.ip = dataValue(event, "IpAddress");
        e.logonType = toInt(dataValue(event, "LogonType"));
        e.status = dataValue(event, "SubStatus");
        if (e.status.empty() || e.status == "0x0") e.status = dataValue(event, "Status");
        ++count;
    }
    return count;
}

AnalysisResult EventLogMonitor::analyze(const std::string& input) const {
    int groupCount = 0, eventCount = 0;
    return analyze(input, 0, 0, groupCount, eventCount);
}

AnalysisResult EventLogMonitor::analyze(const std::string& input,
                                        LogonGroup groupsOut[], int maxGroups,
                                        int& groupCount, int& eventCount) const {
    AnalysisResult result;
    groupCount = 0;
    eventCount = 0;
    if (input.find("<Event") == std::string::npos) {
        if (input.find_first_not_of(" \t\r\n") == std::string::npos) {
            addIndicator(result, "no logon events found");
            result.riskLevel = assignRisk(0);
            return result;
        }
        result.succeeded = false;
        result.errorMessage = "Input is not Windows event XML";
        return result;
    }

    LogonEvent* events = new LogonEvent[MAX_EVENTS];
    int count = parseEvents(input, events, MAX_EVENTS);

    // say so when a big export was cut (exports made with /rd:true list
    // the newest events first, so those are the ones kept)
    long total = 0;
    for (size_t at = input.find("<Event "); at != std::string::npos; at = input.find("<Event ", at + 7))
        ++total;
    bool cut = count == MAX_EVENTS && total > MAX_EVENTS;
    if (cut) {
        // added first, so it is never pushed out by the 10-indicator limit
        std::ostringstream note;
        note << "only the first " << MAX_EVENTS << " of " << total
             << " events in the file were read";
        addIndicator(result, note.str());
    }

    // wevtutil /rd:true gives newest first: reverse, then insertion sort
    // so the sliding window always sees events in time order.
    if (count > 1 && events[0].time > events[count - 1].time) {
        for (int i = 0, j = count - 1; i < j; ++i, --j) {
            LogonEvent swap = events[i];
            events[i] = events[j];
            events[j] = swap;
        }
    }
    for (int i = 1; i < count; ++i) {
        LogonEvent key = events[i];
        int j = i - 1;
        while (j >= 0 && events[j].time > key.time) {
            events[j + 1] = events[j];
            --j;
        }
        events[j + 1] = key;
    }

    HashMap groupIndex(64);        // "user|ip" -> index into groups
    HashMap ipIndex(64);           // ip -> index into ips
    LogonGroup* groups = new LogonGroup[MAX_GROUPS];
    GroupState* states = new GroupState[MAX_GROUPS];
    IpState* ips = new IpState[MAX_IPS];
    int groupsUsed = 0, ipsUsed = 0;
    bool lateLoginAdded = false;

    for (int i = 0; i < count; ++i) {
        const LogonEvent& e = events[i];
        if (isServiceAccount(e.user)) continue;
        if (!e.failed && !personLogon(e.logonType)) continue;
        ++eventCount;

        std::string ipKey = isLocalIp(e.ip) ? "local" : e.ip;
        std::string key = e.user + "|" + ipKey;
        int g = -1;
        if (!groupIndex.find(key, g)) {
            if (groupsUsed >= MAX_GROUPS) continue;
            g = groupsUsed++;
            groupIndex.insert(key, g);
            groups[g].user = e.user;
            groups[g].ip = ipKey;
            groups[g].failures = 0;
            groups[g].successes = 0;
            groups[g].first = e.time;
            groups[g].burst = false;
            states[g].burstAdded = false;
        }
        groups[g].last = e.time;

        int p = -1;
        if (!ipIndex.find(ipKey, p)) {
            if (ipsUsed >= MAX_IPS) continue;
            p = ipsUsed++;
            ipIndex.insert(ipKey, p);
            ips[p].ip = ipKey;
            ips[p].nameCount = 0;
            ips[p].failureStreak = 0;
            ips[p].remoteFailureAdded = false;
            ips[p].successAfterAdded = false;
            ips[p].sprayAdded = false;
        }
        IpState& ip = ips[p];

        if (e.failed) {
            ++groups[g].failures;
            ++ip.failureStreak;

            // sliding window: drop failures older than 10 minutes
            GroupState& state = states[g];
            if (state.window.full()) { int dropped; state.window.pop(dropped); }
            state.window.push(static_cast<int>(e.time - groups[g].first));
            int oldest;
            while (state.window.peek(oldest) &&
                   (e.time - groups[g].first) - oldest > WINDOW_SECONDS)
                state.window.pop(oldest);
            if (state.window.size() >= BURST_FAILURES && !state.burstAdded) {
                state.burstAdded = true;
                groups[g].burst = true;
                result.score += 4;
                addIndicator(result, "5+ failed logins in 10 min for " + e.user +
                             (ipKey == "local" ? " (this PC)" : " from " + ipKey));
            }

            if ((e.logonType == 3 || e.logonType == 10) && !isLocalIp(e.ip) &&
                !ip.remoteFailureAdded) {
                ip.remoteFailureAdded = true;
                result.score += 3;
                addIndicator(result, "failed " + logonTypeName(e.logonType) +
                             " logon from " + e.ip);
            }

            bool known = false;
            for (int k = 0; k < ip.nameCount; ++k)
                if (ip.names[k] == e.user) known = true;
            if (!known && ip.nameCount < MAX_NAMES_PER_IP)
                ip.names[ip.nameCount++] = e.user;
            if (ip.nameCount >= SPRAY_USERS && !ip.sprayAdded) {
                ip.sprayAdded = true;
                result.score += 4;
                addIndicator(result, "password spraying: 5+ usernames tried from " +
                             (ipKey == "local" ? std::string("this PC") : ipKey));
            }
        } else {
            ++groups[g].successes;
            if (ip.failureStreak >= 3 && !ip.successAfterAdded) {
                ip.successAfterAdded = true;
                result.score += 4;
                addIndicator(result, "successful login for " + e.user +
                             " right after 3+ failures");
            }
            ip.failureStreak = 0;
            int hour = localHour(e.time);
            if (hour >= 0 && hour < 5 && e.logonType != 3 && !lateLoginAdded) {
                lateLoginAdded = true;
                result.score += 2;
                addIndicator(result, "login at " + formatLocal(e.time) +
                             " (between 00:00 and 05:00)");
            }
        }
    }

    if (eventCount == 0) addIndicator(result, "no person logon events found");

    for (int g = 0; g < groupsUsed && groupCount < maxGroups; ++g)
        groupsOut[groupCount++] = groups[g];

    delete[] events;
    delete[] groups;
    delete[] states;
    delete[] ips;
    result.riskLevel = assignRisk(result.score);
    result.flagged = result.score > 0;
    return result;
}
