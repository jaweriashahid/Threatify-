#ifndef THREATIFY_JSON_H
#define THREATIFY_JSON_H

#include "../modules/DetectionModule.h"
#include <sstream>
#include <string>

namespace json {

inline std::string escape(const std::string& value) {
    std::string output;
    for (size_t i = 0; i < value.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(value[i]);
        switch (c) {
        case '"': output += "\\\""; break;
        case '\\': output += "\\\\"; break;
        case '\b': output += "\\b"; break;
        case '\f': output += "\\f"; break;
        case '\n': output += "\\n"; break;
        case '\r': output += "\\r"; break;
        case '\t': output += "\\t"; break;
        default:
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

inline std::string quote(const std::string& value) {
    return "\"" + escape(value) + "\"";
}

// The fields of an AnalysisResult, without the surrounding braces, so
// callers can append more fields.
inline std::string resultFields(const AnalysisResult& result) {
    std::ostringstream out;
    out << "\"succeeded\":" << (result.succeeded ? "true" : "false")
        << ",\"score\":" << result.score
        << ",\"riskLevel\":" << quote(result.riskLevel)
        << ",\"flagged\":" << (result.flagged || result.score > 0 ? "true" : "false")
        << ",\"errorMessage\":" << quote(result.errorMessage)
        << ",\"indicators\":[";
    for (int i = 0; i < result.indicatorCount; ++i) {
        if (i) out << ",";
        out << quote(result.indicators[i]);
    }
    out << "]";
    return out.str();
}

}

#endif
