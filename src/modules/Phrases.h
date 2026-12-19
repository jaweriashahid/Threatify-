#ifndef PHRASES_H
#define PHRASES_H

#include <string>

// Urgency and sensitive-information phrases shared by the Message and
// Email checks. Matched on lowercased text. The second block is Roman
// Urdu, as used in Pakistani scam SMS; single words such as "warna" are
// left out because they are common in ordinary chat, and bank warnings
// ("OTP share na karein") do not match "otp share karein".
const int PHRASE_COUNT = 40;
static const std::string PHRASES[PHRASE_COUNT] = {
    "account suspended", "verify your account", "bank details",
    "credit card", "claim your prize", "payment will fail",
    "send me your email", "confirm your password", "urgent action required",
    "your account has been locked", "unusual sign-in", "security alert",
    "wire transfer", "gift card", "bitcoin", "refund pending",
    "tax refund", "delivery fee", "invoice attached", "limited time offer",
    "confirm your identity", "update your payment", "verify your identity",
    "your password expires",
    // Roman Urdu
    "verify karein", "verify karen", "otp bhej", "otp share karein",
    "pin bhej", "cnic bhej", "code share karein", "details bhej",
    "account band ho", "account block ho", "account suspend ho",
    "sim band ho", "inaam", "lucky draw", "processing fee",
    "warna account"
};

#endif
