#ifndef EMAIL_DETECTOR_H
#define EMAIL_DETECTOR_H

#include "DetectionModule.h"

// One "Name: value" header line (folded lines already joined).
struct EmailHeader {
    std::string name;   // lowercase
    std::string value;
};

// What the parser pulled out of a raw email (RFC 5322 + basic MIME).
struct ParsedEmail {
    static const int MAX_HEADERS = 64;
    static const int MAX_ATTACHMENTS = 20;

    EmailHeader headers[MAX_HEADERS];
    int headerCount;
    std::string subject;
    std::string fromName;
    std::string fromAddress;
    std::string fromDomain;
    std::string replyToDomain;
    std::string plainText;
    std::string htmlText;
    std::string attachments[MAX_ATTACHMENTS];
    int attachmentCount;
    int attachmentsSeen;     // all attachments, also past MAX_ATTACHMENTS
    bool tooDeep;            // multipart nested deeper than the parser reads
    bool hasHeaderBlock;

    ParsedEmail() : headerCount(0), attachmentCount(0), attachmentsSeen(0),
                    tooDeep(false), hasHeaderBlock(false) {}

    // Linear search over the header array; returns "" when missing.
    std::string header(const std::string& lowerName) const;
    // Plain text if present, otherwise the HTML with tags removed.
    std::string bodyText() const;
};

class EmailDetector : public DetectionModule {
public:
    AnalysisResult analyze(const std::string& input) const;
    static void parse(const std::string& raw, ParsedEmail& email);
};

// helpers exposed for tests
namespace emailtools {
std::string decodeBase64(const std::string& input);
std::string decodeQuotedPrintable(const std::string& input);
std::string decodeEncodedWords(const std::string& input);
std::string stripHtml(const std::string& html);
}

#endif
