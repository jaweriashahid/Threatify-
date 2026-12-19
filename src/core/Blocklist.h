#ifndef BLOCKLIST_H
#define BLOCKLIST_H

#include "HashMap.h"
#include <string>

// Known phishing/malware URLs from downloaded feeds, kept in a HashMap
// for O(1) average lookup. Both the full URL and its host are stored.
class Blocklist {
public:
    Blocklist();

    // Reads every *.txt file in the folder (one URL per line, # comments).
    // Returns the number of URLs read.
    int loadFolder(const std::string& folder);
    int loadFile(const std::string& path);
    void addUrl(const std::string& url);
    void clear();

    // 0 = not listed, 1 = host listed, 2 = exact URL listed
    int check(const std::string& url) const;

    bool loaded() const { return urls_ > 0; }
    int urlCount() const { return urls_; }
    const HashMap& table() const { return table_; }

    static std::string normaliseUrl(const std::string& url);

private:
    HashMap table_;
    int urls_;
};

// The one blocklist shared by every check in this process.
Blocklist& sharedBlocklist();

#endif
