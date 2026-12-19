#include "LoginMonitor.h"

#include "../core/Queue.h"
#include <sstream>

AnalysisResult LoginMonitor::analyze(const std::string& input) const {
    AnalysisResult result;
    Queue<256> failures;
    int streak = 0;
    bool thresholdAdded = false;
    bool successAdded = false;
    bool unusualAdded = false;
    int previousMinute = -1;
    int dayOffset = 0;
    std::istringstream lines(input);
    std::string line;

    while (std::getline(lines, line)) {
        if (line.empty()) continue;
        std::istringstream fields(line);
        std::string time, status;
        if (!(fields >> time >> status) || fields >> time) {
            result.succeeded = false;
            result.errorMessage = "Malformed login line";
            return result;
        }
        if (time.size() != 5 || time[2] != ':') {
            result.succeeded = false;
            result.errorMessage = "Time must be HH:MM";
            return result;
        }
        int hour = 0, minute = 0;
        if (time[0] < '0' || time[0] > '9' ||
            time[1] < '0' || time[1] > '9' ||
            time[3] < '0' || time[3] > '9' ||
            time[4] < '0' || time[4] > '9') {
            result.succeeded = false;
            result.errorMessage = "Time contains non-digits";
            return result;
        }
        hour = (time[0] - '0') * 10 + time[1] - '0';
        minute = (time[3] - '0') * 10 + time[4] - '0';
        if (hour > 23 || minute > 59) {
            result.succeeded = false;
            result.errorMessage = "Invalid hour or minute";
            return result;
        }
        if (status != "S" && status != "F") {
            result.succeeded = false;
            result.errorMessage = "Status must be S or F";
            return result;
        }

        int current = hour * 60 + minute;
        if (previousMinute >= 0 && current < previousMinute)
            dayOffset += 24 * 60;
        previousMinute = current;
        current += dayOffset;
        if (hour < 5 && !unusualAdded) {
            result.score += 2;
            addIndicator(result, "login between 00:00 and 04:59");
            unusualAdded = true;
        }

        if (status == "F") {
            failures.push(current);
            ++streak;
            int oldest;
            while (failures.peek(oldest) && current - oldest > 10) {
                failures.pop(oldest);
            }
            if (failures.size() >= 5 && !thresholdAdded) {
                result.score += 4;
                addIndicator(result, "5 failures within 10 minutes");
                thresholdAdded = true;
            }
        } else {
            if (streak >= 3 && !successAdded) {
                result.score += 3;
                addIndicator(result, "success after 3 or more failures");
                successAdded = true;
            }
            streak = 0;
        }
    }

    result.riskLevel = assignRisk(result.score);
    return result;
}
