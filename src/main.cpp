#include "app/ThreatifyApp.h"
#include "modules/LoginMonitor.h"
#include "modules/MessageDetector.h"
#include "modules/URLDetector.h"
#include "modules/USBMonitor.h"

#include <iostream>
#include <string>

namespace {
std::string jsonEscape(const std::string& value) {
    std::string output;
    for (size_t i = 0; i < value.size(); ++i) {
        switch (value[i]) {
        case '"': output += "\\\""; break;
        case '\\': output += "\\\\"; break;
        case '\b': output += "\\b"; break;
        case '\f': output += "\\f"; break;
        case '\n': output += "\\n"; break;
        case '\r': output += "\\r"; break;
        case '\t': output += "\\t"; break;
        default:
            unsigned char c = static_cast<unsigned char>(value[i]);
            if (c < 0x20) {
                const char hex[] = "0123456789abcdef";
                output += "\\u00";
                output += hex[(c >> 4) & 0x0f];
                output += hex[c & 0x0f];
            } else {
                output += value[i];
            }
        }
    }
    return output;
}

void printJson(const AnalysisResult& result) {
    std::cout << "{\"succeeded\":" << (result.succeeded ? "true" : "false")
              << ",\"score\":" << result.score
              << ",\"riskLevel\":\"" << jsonEscape(result.riskLevel)
              << "\",\"flagged\":" << (result.flagged ? "true" : "false")
              << ",\"errorMessage\":\""
              << jsonEscape(result.errorMessage)
              << "\",\"indicators\":[";
    for (int i = 0; i < result.indicatorCount; ++i) {
        if (i) std::cout << ",";
        std::cout << "\"" << jsonEscape(result.indicators[i]) << "\"";
    }
    std::cout << "]}\n";
}
}

int main(int argc, char* argv[]) {
    if (argc >= 2 && std::string(argv[1]) == "--json") {
        if (argc < 4) {
            std::cout << "{\"succeeded\":false,\"errorMessage\":\""
                         "Missing module or input\"}\n";
            return 1;
        }

        std::string module(argv[2]);
        std::string input(argv[3]);
        AnalysisResult result;
        if (module == "login") {
            LoginMonitor detector;
            result = detector.analyze(input);
        } else if (module == "url") {
            URLDetector detector;
            result = detector.analyze(input);
        } else if (module == "message") {
            MessageDetector detector;
            result = detector.analyze(input);
        } else if (module == "usb") {
            USBMonitor detector;
            result = detector.analyze(input);
        } else {
            result.succeeded = false;
            result.errorMessage = "Unknown module";
        }
        printJson(result);
        return result.succeeded ? 0 : 1;
    }

    ThreatifyApp app;
    app.run();
    return 0;
}
