#ifndef URL_TOOLS_H
#define URL_TOOLS_H

#include <string>

// Helpers shared by the URL, message and email checks.
namespace urltools {

const int BRAND_COUNT = 12;
extern const std::string BRANDS[BRAND_COUNT];

std::string lower(std::string value);
bool endsWith(const std::string& value, const std::string& suffix);
bool containsWholeWord(const std::string& text, const std::string& word);

// "https://User@Login.PayPal.com:443/x" -> "login.paypal.com" (no www.)
std::string extractHost(const std::string& url, bool& hasUserInfo);
std::string extractHost(const std::string& url);
std::string extractPath(const std::string& url);

int editDistance(const std::string& a, const std::string& b);
std::string normaliseLeet(std::string value);

// host is a brand domain or one of its subdomains
bool trustedBrand(const std::string& host);
bool allowlisted(const std::string& host);
// a hyphen-separated piece of the first label is a brand name
bool brandPiece(const std::string& host);
// returns the brand the host imitates (1-2 edits away), or ""
std::string lookalikeOf(const std::string& host);
// a == b, or one is a subdomain of the other
bool sameSite(const std::string& a, const std::string& b);
// brand label ("paypal") appearing as a whole word in text, or ""
std::string brandNamedIn(const std::string& text);
// the brand domain whose label is given, e.g. "paypal" -> "paypal.com"
std::string brandDomain(const std::string& label);
// next http(s):// or www. link at or after position; position moves past it
// (npos when there are no more). Text should be lowercase.
// Next link in text from position: http(s)://..., www.... or a bare domain
// with a common ending (paypa1.com/login). lowered is lower(text), same
// length; the link is returned with its original case.
std::string nextLink(const std::string& text, const std::string& lowered, size_t& position);

// True for word.word with a common domain ending (paypa1.com/login).
bool looksLikeDomain(const std::string& text);

}

#endif
