#ifndef SUPABASE_SYNC_H
#define SUPABASE_SYNC_H

#include "../core/ReportManager.h"
#include <string>

class SupabaseSync {
public:
    bool signIn(const std::string& email, const std::string& password);
    bool sync(const ReportManager& reports);
    bool isSignedIn() const;

private:
    std::string accessToken_;
    bool readConfig(std::string& url, std::string& publishableKey) const;
    bool runCurl(const std::string& configPath, int& httpStatus) const;
};

#endif
