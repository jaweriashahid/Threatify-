#include "EmailDetector.h"

#include "../core/HashMap.h"
#include "Attachments.h"
#include "Phrases.h"
#include "URLDetector.h"
#include "UrlTools.h"

#include <cctype>
#include <cstdlib>
#include <sstream>

using urltools::lower;

namespace emailtools {

std::string decodeBase64(const std::string& input) {
    std::string output;
    int buffer = 0, bits = 0;
    for (size_t i = 0; i < input.size(); ++i) {
        char c = input[i];
        int value;
        if (c >= 'A' && c <= 'Z') value = c - 'A';
        else if (c >= 'a' && c <= 'z') value = c - 'a' + 26;
        else if (c >= '0' && c <= '9') value = c - '0' + 52;
        else if (c == '+' || c == '-') value = 62;
        else if (c == '/' || c == '_') value = 63;
        else if (c == '=') break;
        else continue;                     // skip line breaks and spaces
        buffer = (buffer << 6) | value;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            output += static_cast<char>((buffer >> bits) & 0xFF);
        }
    }
    return output;
}

namespace {
int hexValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}
}

std::string decodeQuotedPrintable(const std::string& input) {
    std::string output;
    for (size_t i = 0; i < input.size(); ++i) {
        if (input[i] != '=') { output += input[i]; continue; }
        if (i + 1 < input.size() && input[i + 1] == '\n') { ++i; continue; }
        if (i + 2 < input.size() && input[i + 1] == '\r' && input[i + 2] == '\n') {
            i += 2;
            continue;
        }
        if (i + 2 < input.size()) {
            int high = hexValue(input[i + 1]), low = hexValue(input[i + 2]);
            if (high >= 0 && low >= 0) {
                output += static_cast<char>(high * 16 + low);
                i += 2;
                continue;
            }
        }
        output += '=';
    }
    return output;
}

// =?UTF-8?B?...?= and =?UTF-8?Q?...?= in headers
std::string decodeEncodedWords(const std::string& input) {
    std::string output;
    size_t position = 0;
    while (position < input.size()) {
        size_t start = input.find("=?", position);
        if (start == std::string::npos) break;
        size_t q1 = input.find('?', start + 2);
        size_t q2 = q1 == std::string::npos ? q1 : input.find('?', q1 + 1);
        size_t end = q2 == std::string::npos ? q2 : input.find("?=", q2 + 1);
        if (end == std::string::npos) break;
        std::string between = input.substr(position, start - position);
        bool onlySpace = between.find_first_not_of(" \t\r\n") == std::string::npos;
        if (!(onlySpace && position > 0 && !output.empty())) output += between;
        char encoding = static_cast<char>(std::toupper(
            static_cast<unsigned char>(input[q1 + 1])));
        std::string text = input.substr(q2 + 1, end - q2 - 1);
        if (encoding == 'B') {
            output += decodeBase64(text);
        } else {
            for (size_t i = 0; i < text.size(); ++i)
                if (text[i] == '_') text[i] = ' ';
            output += decodeQuotedPrintable(text);
        }
        position = end + 2;
    }
    if (position < input.size()) output += input.substr(position);
    return output;
}

void appendUtf8(std::string& output, unsigned long code) {
    if (code < 0x80) {
        output += static_cast<char>(code);
    } else if (code < 0x800) {
        output += static_cast<char>(0xC0 | (code >> 6));
        output += static_cast<char>(0x80 | (code & 0x3F));
    } else if (code < 0x10000) {
        output += static_cast<char>(0xE0 | (code >> 12));
        output += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
        output += static_cast<char>(0x80 | (code & 0x3F));
    } else {
        output += static_cast<char>(0xF0 | (code >> 18));
        output += static_cast<char>(0x80 | ((code >> 12) & 0x3F));
        output += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
        output += static_cast<char>(0x80 | (code & 0x3F));
    }
}

// Decodes &amp; &lt; &gt; &nbsp; &quot; &#39; and numeric entities, keeping
// tags. Browsers decode these in href values, so links are read after it.
std::string decodeEntities(const std::string& html) {
    std::string lowered = lower(html);
    std::string output;
    size_t i = 0;
    while (i < html.size()) {
        if (html[i] == '&') {
            const char* names[] = {"&amp;", "&lt;", "&gt;", "&nbsp;", "&quot;", "&#39;", "&apos;"};
            const char values[] = {'&', '<', '>', ' ', '"', '\'', '\''};
            bool matched = false;
            for (int k = 0; k < 7; ++k) {
                std::string name = names[k];
                if (lowered.compare(i, name.size(), name) == 0) {
                    output += values[k];
                    i += name.size();
                    matched = true;
                    break;
                }
            }
            if (matched) continue;
            if (i + 2 < html.size() && html[i + 1] == '#') {
                bool hex = html[i + 2] == 'x' || html[i + 2] == 'X';
                size_t digits = i + (hex ? 3 : 2);
                size_t end = digits;
                while (end < html.size() && end - digits <= 7 &&
                       std::isxdigit(static_cast<unsigned char>(html[end]))) ++end;
                if (end > digits) {
                    std::string number = html.substr(digits, end - digits);
                    char* endPointer = 0;
                    unsigned long code = std::strtoul(number.c_str(), &endPointer, hex ? 16 : 10);
                    if (endPointer && *endPointer == '\0' && code > 0 && code <= 0x10FFFF) {
                        if (code == 0xA0) code = ' ';
                        appendUtf8(output, code);
                        i = end < html.size() && html[end] == ';' ? end + 1 : end;
                        continue;
                    }
                }
            }
        }
        output += html[i++];
    }
    return output;
}

std::string stripHtml(const std::string& html) {
    std::string lowered = lower(html);
    std::string output;
    size_t i = 0;
    while (i < html.size()) {
        if (html[i] == '<') {
            if (lowered.compare(i, 7, "<script") == 0 ||
                lowered.compare(i, 6, "<style") == 0) {
                std::string close = lowered.compare(i, 7, "<script") == 0
                    ? "</script>" : "</style>";
                size_t end = lowered.find(close, i);
                i = end == std::string::npos ? html.size() : end + close.size();
                continue;
            }
            size_t end = html.find('>', i);
            if (end == std::string::npos) break;
            output += ' ';
            i = end + 1;
            continue;
        }
        if (html[i] == '&') {
            const char* names[] = {"&amp;", "&lt;", "&gt;", "&nbsp;", "&quot;", "&#39;"};
            const char values[] = {'&', '<', '>', ' ', '"', '\''};
            bool matched = false;
            for (int k = 0; k < 6; ++k) {
                std::string name = names[k];
                if (lowered.compare(i, name.size(), name) == 0) {
                    output += values[k];
                    i += name.size();
                    matched = true;
                    break;
                }
            }
            if (matched) continue;
            // numeric entities: &#46; &#x2e; (used to hide "www.paypal.com")
            if (i + 2 < html.size() && html[i + 1] == '#') {
                bool hex = html[i + 2] == 'x' || html[i + 2] == 'X';
                size_t digits = i + (hex ? 3 : 2);
                size_t semicolon = html.find(';', digits);
                if (semicolon != std::string::npos && semicolon > digits && semicolon - digits <= 7) {
                    std::string number = html.substr(digits, semicolon - digits);
                    char* endPointer = 0;
                    unsigned long code = std::strtoul(number.c_str(), &endPointer, hex ? 16 : 10);
                    if (endPointer && *endPointer == '\0' && code > 0 && code <= 0x10FFFF) {
                        appendUtf8(output, code);
                        i = semicolon + 1;
                        continue;
                    }
                }
            }
        }
        output += html[i++];
    }
    // collapse runs of whitespace
    std::string compact;
    bool space = false;
    for (size_t k = 0; k < output.size(); ++k) {
        char c = output[k];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            if (!space && !compact.empty()) compact += ' ';
            space = true;
        } else {
            compact += c;
            space = false;
        }
    }
    if (!compact.empty() && compact[compact.size() - 1] == ' ')
        compact.erase(compact.size() - 1);
    return compact;
}

}

using namespace emailtools;

namespace {

std::string trim(const std::string& value) {
    size_t first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    size_t last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

// Splits raw text into header lines and body at the first blank line.
// Folded header lines (starting with space/tab) are joined.
std::string findHeader(const EmailHeader headers[], int count,
                       const std::string& name);

// Mail from big providers can carry dozens of X- headers before From or
// Content-Type, so the last slots are kept for the headers the checks use.
bool importantHeader(const std::string& name) {
    const char* names[] = {"from", "reply-to", "subject", "sender", "return-path",
                           "content-type", "content-transfer-encoding",
                           "content-disposition", "authentication-results",
                           "received-spf", "mime-version"};
    for (int i = 0; i < 11; ++i)
        if (name == names[i]) return true;
    return false;
}

size_t readHeaders(const std::string& raw, EmailHeader headers[], int maxHeaders,
                   int& count) {
    const int RESERVED = 16;
    count = 0;
    bool lastKept = false;
    size_t position = 0;
    while (position < raw.size()) {
        size_t end = raw.find('\n', position);
        if (end == std::string::npos) end = raw.size();
        std::string line = raw.substr(position, end - position);
        if (!line.empty() && line[line.size() - 1] == '\r')
            line.erase(line.size() - 1);
        position = end + 1;
        if (line.empty()) return position;                 // body starts here
        if (line[0] == ' ' || line[0] == '\t') {
            // continuation of the previous header, only if that one was kept
            if (lastKept && count > 0) headers[count - 1].value += " " + trim(line);
            continue;
        }
        size_t colon = line.find(':');
        lastKept = false;
        if (colon == std::string::npos || colon == 0) continue;
        std::string name = lower(trim(line.substr(0, colon)));
        // the reserved slots hold only the first of each important header,
        // so repeating one (70 x MIME-Version) cannot use them up
        bool room = count < maxHeaders - RESERVED ||
                    (count < maxHeaders && importantHeader(name) &&
                     findHeader(headers, count, name).empty());
        if (room) {
            headers[count].name = name;
            headers[count].value = trim(line.substr(colon + 1));
            ++count;
            lastKept = true;
        }
    }
    return raw.size();
}

std::string findHeader(const EmailHeader headers[], int count,
                       const std::string& name) {
    for (int i = 0; i < count; ++i)
        if (headers[i].name == name) return headers[i].value;
    return "";
}

// value of name=... or name="..." inside a header like Content-Type
std::string headerParam(const std::string& header, const std::string& name) {
    std::string lowered = lower(header);
    size_t position = 0;
    while ((position = lowered.find(name + "=", position)) != std::string::npos) {
        if (position > 0 && lowered[position - 1] != ';' &&
            lowered[position - 1] != ' ' && lowered[position - 1] != '\t') {
            position += name.size();
            continue;
        }
        size_t start = position + name.size() + 1;
        if (start < header.size() && header[start] == '"') {
            size_t end = header.find('"', start + 1);
            return header.substr(start + 1, end == std::string::npos
                                 ? std::string::npos : end - start - 1);
        }
        size_t end = header.find_first_of("; \t", start);
        return header.substr(start, end == std::string::npos
                             ? std::string::npos : end - start);
    }
    return "";
}

// filename="a.pdf", filename*=UTF-8''a.pdf.exe (RFC 2231, used by Gmail
// and Outlook), filename*0=..., or an encoded word =?UTF-8?B?...?=
std::string attachmentName(const std::string& header, const std::string& name) {
    std::string value = headerParam(header, name);
    if (value.empty()) {
        std::string extended = headerParam(header, name + "*");
        if (extended.empty()) extended = headerParam(header, name + "*0*");
        if (extended.empty()) extended = headerParam(header, name + "*0");
        size_t quote = extended.find('\'');
        size_t second = quote == std::string::npos ? std::string::npos : extended.find('\'', quote + 1);
        if (second != std::string::npos) extended = extended.substr(second + 1);
        std::string decoded;
        for (size_t i = 0; i < extended.size(); ++i) {
            if (extended[i] == '%' && i + 2 < extended.size() &&
                std::isxdigit(static_cast<unsigned char>(extended[i + 1])) &&
                std::isxdigit(static_cast<unsigned char>(extended[i + 2]))) {
                decoded += static_cast<char>(std::strtol(extended.substr(i + 1, 2).c_str(), 0, 16));
                i += 2;
            } else {
                decoded += extended[i];
            }
        }
        value = decoded;
    }
    return emailtools::decodeEncodedWords(value);
}

std::string domainOf(const std::string& address) {
    size_t at = address.rfind('@');
    if (at == std::string::npos) return "";
    std::string domain = lower(address.substr(at + 1));
    size_t end = domain.find_first_of("> \t;,");
    if (end != std::string::npos) domain = domain.substr(0, end);
    return domain;
}

// "Name" <user@domain> | user@domain | <user@domain>
void parseAddress(const std::string& header, std::string& name,
                  std::string& address) {
    std::string value = decodeEncodedWords(header);
    size_t open = value.rfind('<');
    size_t close = value.rfind('>');
    if (open != std::string::npos && close != std::string::npos && close > open) {
        address = trim(value.substr(open + 1, close - open - 1));
        name = trim(value.substr(0, open));
    } else {
        address = trim(value);
        name = "";
    }
    if (name.size() >= 2 && name[0] == '"' && name[name.size() - 1] == '"')
        name = name.substr(1, name.size() - 2);
}

void parsePart(const std::string& raw, ParsedEmail& email, int depth);

bool dangerousName(const std::string& name) {
    return attachments::hasDoubleExtension(name) || attachments::isRisky(name);
}

void addAttachment(ParsedEmail& email, const std::string& name) {
    if (name.empty()) return;
    ++email.attachmentsSeen;
    std::string clean = lower(decodeEncodedWords(name));
    // Windows drops trailing dots and spaces when saving: "invoice.exe. "
    while (!clean.empty() && (clean[clean.size() - 1] == '.' || clean[clean.size() - 1] == ' '))
        clean.erase(clean.size() - 1);
    if (clean.empty()) clean = "(unnamed)";
    if (email.attachmentCount < ParsedEmail::MAX_ATTACHMENTS) {
        email.attachments[email.attachmentCount++] = clean;
        return;
    }
    // list full: a dangerous name takes the place of a harmless one, so 20
    // harmless attachments in front cannot hide it
    if (!dangerousName(clean)) return;
    for (int i = email.attachmentCount - 1; i >= 0; --i) {
        if (!dangerousName(email.attachments[i])) {
            email.attachments[i] = clean;
            return;
        }
    }
}

void parseBody(const std::string& body, const EmailHeader headers[], int count,
               ParsedEmail& email, int depth) {
    std::string type = findHeader(headers, count, "content-type");
    std::string typeLower = lower(type);
    std::string encoding = lower(findHeader(headers, count,
                                            "content-transfer-encoding"));
    std::string disposition = findHeader(headers, count, "content-disposition");

    std::string filename = attachmentName(disposition, "filename");
    if (filename.empty()) filename = attachmentName(type, "name");
    if (!filename.empty() || lower(disposition).find("attachment") == 0) {
        addAttachment(email, filename.empty() ? std::string("(unnamed)") : filename);
        return;
    }

    if (typeLower.find("multipart/") == 0 && depth >= 8) {
        email.tooDeep = true;
        return;
    }
    if (typeLower.find("multipart/") == 0) {
        std::string boundary = headerParam(type, "boundary");
        if (boundary.empty()) return;
        std::string marker = "--" + boundary;
        size_t position = body.find(marker);
        while (position != std::string::npos) {
            size_t start = body.find('\n', position);
            if (start == std::string::npos) break;
            ++start;
            if (body.compare(position, marker.size() + 2, marker + "--") == 0) break;
            size_t next = body.find(marker, start);
            std::string part = body.substr(start, next == std::string::npos
                                           ? std::string::npos : next - start);
            parsePart(part, email, depth + 1);
            position = next;
        }
        return;
    }

    std::string decoded = body;
    if (encoding.find("base64") != std::string::npos) decoded = decodeBase64(body);
    else if (encoding.find("quoted-printable") != std::string::npos)
        decoded = decodeQuotedPrintable(body);

    if (typeLower.find("text/html") == 0) email.htmlText += decoded + "\n";
    else if (typeLower.empty() || typeLower.find("text/") == 0)
        email.plainText += decoded + "\n";
}

void parsePart(const std::string& raw, ParsedEmail& email, int depth) {
    EmailHeader headers[24];
    int count = 0;
    size_t bodyStart = readHeaders(raw, headers, 24, count);
    std::string body = bodyStart < raw.size() ? raw.substr(bodyStart) : "";
    parseBody(body, headers, count, email, depth);
}

namespace {
// End of the tag that starts at position: the first '>' outside quotes.
size_t tagEndOf(const std::string& html, size_t position) {
    char quote = 0;
    for (size_t i = position; i < html.size(); ++i) {
        char c = html[i];
        if (quote) { if (c == quote) quote = 0; }
        else if (c == '"' || c == '\'') quote = c;
        else if (c == '>') return i;
    }
    return std::string::npos;
}

// The value of one attribute in a tag, read the way browsers do:
// any whitespace or '/' between attributes, spaces around '=', quotes.
std::string attributeOf(const std::string& tag, const std::string& wanted) {
    size_t i = 0;
    while (i < tag.size() && !std::isspace(static_cast<unsigned char>(tag[i])) && tag[i] != '/') ++i; // tag name
    while (i < tag.size()) {
        while (i < tag.size() && (std::isspace(static_cast<unsigned char>(tag[i])) || tag[i] == '/')) ++i;
        size_t nameStart = i;
        while (i < tag.size() && !std::isspace(static_cast<unsigned char>(tag[i])) && tag[i] != '=' && tag[i] != '/') ++i;
        std::string name = lower(tag.substr(nameStart, i - nameStart));
        while (i < tag.size() && std::isspace(static_cast<unsigned char>(tag[i]))) ++i;
        std::string value;
        if (i < tag.size() && tag[i] == '=') {
            ++i;
            while (i < tag.size() && std::isspace(static_cast<unsigned char>(tag[i]))) ++i;
            if (i < tag.size() && (tag[i] == '"' || tag[i] == '\'')) {
                char quote = tag[i++];
                size_t end = tag.find(quote, i);
                if (end == std::string::npos) end = tag.size();
                value = tag.substr(i, end - i);
                i = end + 1;
            } else {
                size_t start = i;
                while (i < tag.size() && !std::isspace(static_cast<unsigned char>(tag[i]))) ++i;
                value = tag.substr(start, i - start);
            }
        }
        if (name == wanted) return trim(value);
        if (name.empty() && i < tag.size()) ++i;
    }
    return "";
}

// Text of an element with the tags removed and nothing put in their place,
// so <span>www.</span><span>paypal.com</span> reads as www.paypal.com.
std::string textWithoutTags(const std::string& html) {
    std::string out;
    size_t i = 0;
    while (i < html.size()) {
        if (html[i] == '<') {
            size_t end = tagEndOf(html, i);
            if (end == std::string::npos) break;
            i = end + 1;
            continue;
        }
        out += html[i++];
    }
    return trim(stripHtml(out));
}
}

// Finds <a href="X">text</a> where the text looks like a domain that is
// different from the real destination. Returns "shown -> real" or "".
std::string linkTextMismatch(const std::string& html) {
    std::string lowered = lower(html);
    size_t position = 0;
    while ((position = lowered.find("<a", position)) != std::string::npos) {
        // only <a ...> or <a/...>, not <abbr> or <article>
        if (position + 2 >= lowered.size() ||
            std::string(" \t\r\n\f/").find(lowered[position + 2]) == std::string::npos) {
            position += 2;
            continue;
        }
        size_t tagEnd = tagEndOf(html, position);
        if (tagEnd == std::string::npos) break;
        std::string href = decodeEntities(attributeOf(html.substr(position + 1, tagEnd - position - 1), "href"));
        if (href.empty()) {            // <a name=x>: look inside it, not past it
            position = tagEnd + 1;
            continue;
        }
        size_t close = lowered.find("</a", tagEnd);
        size_t nextAnchor = lowered.find("<a ", tagEnd);
        if (close == std::string::npos) close = nextAnchor;
        else if (nextAnchor != std::string::npos && nextAnchor < close) close = nextAnchor;
        if (close == std::string::npos) close = lowered.size();
        std::string shown = textWithoutTags(html.substr(tagEnd + 1, close - tagEnd - 1));
        position = close;
        if (shown.empty() || shown.find(' ') != std::string::npos)
            continue;
        if (shown.find('.') == std::string::npos) continue;
        std::string shownHost = urltools::extractHost(shown);
        std::string realHost = urltools::extractHost(href);
        if (shownHost.find('.') == std::string::npos || realHost.empty()) continue;
        if (lower(href).find("mailto:") == 0) continue;
        if (!urltools::sameSite(shownHost, realHost))
            return shownHost + " -> " + realHost;
    }
    return "";
}

}

std::string ParsedEmail::header(const std::string& lowerName) const {
    return findHeader(headers, headerCount, lowerName);
}

std::string ParsedEmail::bodyText() const {
    std::string text = trim(plainText);
    if (!text.empty()) return text;
    return stripHtml(htmlText);
}

void EmailDetector::parse(const std::string& raw, ParsedEmail& email) {
    size_t bodyStart = readHeaders(raw, email.headers, ParsedEmail::MAX_HEADERS,
                                   email.headerCount);
    email.hasHeaderBlock = email.headerCount > 0 &&
        (!email.header("from").empty() || !email.header("subject").empty());
    if (!email.hasHeaderBlock) {           // pasted body only
        email.headerCount = 0;
        email.plainText = raw;
        return;
    }
    email.subject = decodeEncodedWords(email.header("subject"));
    parseAddress(email.header("from"), email.fromName, email.fromAddress);
    email.fromDomain = domainOf(email.fromAddress);
    std::string replyName, replyAddress;
    parseAddress(email.header("reply-to"), replyName, replyAddress);
    email.replyToDomain = domainOf(replyAddress);

    std::string body = bodyStart < raw.size() ? raw.substr(bodyStart) : "";
    parseBody(body, email.headers, email.headerCount, email, 0);
}

AnalysisResult EmailDetector::analyze(const std::string& input) const {
    AnalysisResult result;
    if (input.find_first_not_of(" \t\r\n") == std::string::npos) {
        result.succeeded = false;
        result.errorMessage = "Email is empty";
        return result;
    }

    ParsedEmail email;
    parse(input, email);

    if (email.hasHeaderBlock) {
        // 1. Display-name spoofing: "PayPal Support" <x@other-domain>
        std::string named = urltools::brandNamedIn(email.fromName);
        if (!named.empty()) {
            std::string real = urltools::brandDomain(named);
            if (!urltools::sameSite(email.fromDomain, real) &&
                !urltools::trustedBrand(email.fromDomain)) {
                result.score += 4;
                addIndicator(result, "sender name says " + named +
                             " but address is @" + email.fromDomain);
            }
        }

        // 2. Lookalike sender domain (same check as the URL module)
        std::string closest = urltools::lookalikeOf(email.fromDomain);
        if (!closest.empty()) {
            result.score += 5;
            addIndicator(result, "sender domain is a lookalike of " + closest);
        } else if (!urltools::trustedBrand(email.fromDomain) &&
                   urltools::brandPiece(email.fromDomain)) {
            result.score += 5;
            addIndicator(result, "brand name inside sender domain " + email.fromDomain);
        }

        // 3. Replies go somewhere else
        if (!email.replyToDomain.empty() && !email.fromDomain.empty() &&
            !urltools::sameSite(email.replyToDomain, email.fromDomain)) {
            result.score += 3;
            addIndicator(result, "Reply-To goes to " + email.replyToDomain +
                         ", not " + email.fromDomain);
        }

        // 4. Sender authentication results from the receiving server
        std::string auth = lower(email.header("authentication-results"));
        if (auth.empty()) {
            addIndicator(result, "sender authentication not checked (no header)");
        } else {
            if (auth.find("spf=fail") != std::string::npos ||
                auth.find("spf=softfail") != std::string::npos) {
                result.score += 2;
                addIndicator(result, "SPF check failed");
            }
            if (auth.find("dkim=fail") != std::string::npos) {
                result.score += 2;
                addIndicator(result, "DKIM signature failed");
            }
            if (auth.find("dmarc=fail") != std::string::npos) {
                result.score += 3;
                addIndicator(result, "DMARC check failed");
            }
        }
    }

    // 5. Link text that shows one domain but opens another
    std::string mismatch = linkTextMismatch(email.htmlText);
    if (!mismatch.empty()) {
        result.score += 4;
        addIndicator(result, "link text and destination differ: " + mismatch);
    }

    // 6. Attachments (checks moved from the old USB module)
    int attachmentPoints = 0;
    for (int i = 0; i < email.attachmentCount; ++i) {
        const std::string& name = email.attachments[i];
        if (attachments::hasDoubleExtension(name)) {
            result.score += 3;
            addIndicator(result, "double extension attachment: " + name);
        }
        if (attachments::isRisky(name) && attachmentPoints < 6) {
            // the first program or script attachment alone is Medium
            int points = attachmentPoints == 0 ? 4 : 2;
            result.score += points;
            attachmentPoints += points;
            addIndicator(result, "risky attachment: " + name);
        }
    }

    // A message has one From and one Content-Type; a second one is a known
    // trick, because mail apps differ in which one they show or use.
    {
        const char* single[] = {"from", "content-type", "subject", "reply-to"};
        for (int k = 0; k < 4; ++k) {
            int seen = 0;
            for (int i = 0; i < email.headerCount; ++i)
                if (email.headers[i].name == single[k]) ++seen;
            if (seen > 1) {
                result.score += k == 0 ? 4 : 2;
                addIndicator(result, std::string("the email has ") + (seen == 2 ? "two" : "several") +
                                     " " + single[k] + " headers (mail apps may show a different one)");
            }
        }
    }

    if (email.attachmentsSeen > email.attachmentCount) {
        std::ostringstream note;
        note << email.attachmentsSeen << " attachments; only " << email.attachmentCount
             << " are listed (dangerous ones first)";
        addIndicator(result, note.str());
    }
    if (email.tooDeep) {
        result.score += 4;
        addIndicator(result, "parts nested more than 8 levels deep were not read");
    }

    // 7. Urgency / sensitive-information phrases
    std::string text = lower(email.subject + " " + email.bodyText());
    for (size_t i = 0; i < text.size(); ++i)
        if (text[i] == '\n' || text[i] == '\r' || text[i] == '\t') text[i] = ' ';
    for (int i = 0; i < PHRASE_COUNT; ++i) {
        if (text.find(PHRASES[i]) != std::string::npos) {
            result.score += 2;
            addIndicator(result, "phrase: " + PHRASES[i]);
        }
    }

    // 8. Every link (href values and plain-text links) through the URL check
    // links keep their case: exact blocklist entries (Google Forms, short
    // links) have case-sensitive paths
    std::string linkSource = email.plainText + " " + decodeEntities(email.htmlText);
    for (size_t i = 0; i < linkSource.size(); ++i)
        if (linkSource[i] == '"' || linkSource[i] == '\'') linkSource[i] = ' ';
    std::string linkLower = lower(linkSource);
    URLDetector urlDetector;
    AnalysisResult worst;
    std::string worstLink;
    size_t position = 0;
    // each different link once (the whole link: user info, backslashes and
    // paths all count), so repeating harmless links cannot hide one
    const int MAX_LINKS = 5000;
    HashMap seenLinks(256);
    int checked = 0;
    bool tooMany = false;
    while (position != std::string::npos) {
        std::string link = urltools::nextLink(linkSource, linkLower, position);
        if (link.empty()) break;
        if (!seenLinks.insert(link, 1)) continue;
        if (checked >= MAX_LINKS) { tooMany = true; break; }
        ++checked;
        AnalysisResult url = urlDetector.analyze(link);
        if (url.succeeded && url.score > worst.score) {
            worst = url;
            worstLink = urltools::extractHost(link);
        }
    }
    if (tooMany) {
        result.score += 4;
        addIndicator(result, "more than 5000 different links; the rest were not checked");
    }
    if (worst.score > 0) {
        result.score += worst.score;
        for (int i = 0; i < worst.indicatorCount; ++i)
            addIndicator(result, "link " + worstLink + ": " + worst.indicators[i]);
    }

    result.riskLevel = assignRisk(result.score);
    result.flagged = result.score > 0;
    return result;
}
