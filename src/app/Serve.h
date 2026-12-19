#ifndef THREATIFY_SERVE_H
#define THREATIFY_SERVE_H

#include <string>

// Long-running helper for the desktop app. Reads one request per line
// from stdin and writes one JSON line per request to stdout:
//   id <TAB> command <TAB> argument
// The argument escapes \n, \r, \t and \\ so it fits on one line.
namespace serve {
int run();
std::string unescapeArgument(const std::string& value);
// Handles one already-split request; returns the JSON line (no newline).
std::string handle(const std::string& id, const std::string& command,
                   const std::string& argument);
}

#endif
