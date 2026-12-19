#include "app/Json.h"
#include "app/Serve.h"
#include "app/ThreatifyApp.h"

#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    // Desktop app helper: one request per line on stdin.
    if (argc >= 2 && std::string(argv[1]) == "--serve") return serve::run();

    // One-off check, used by tests/ai-eval.js:
    //   threatify.exe --json url|message|login|email|login-events <input>
    if (argc >= 2 && std::string(argv[1]) == "--json") {
        if (argc < 4) {
            std::cout << "{\"succeeded\":false,\"errorMessage\":"
                         "\"Missing module or input\"}\n";
            return 1;
        }
        std::string reply = serve::handle("cli", std::string("analyze-") + argv[2],
                                          argv[3]);
        std::cout << reply << "\n";
        return reply.find("\"succeeded\":false") == std::string::npos ? 0 : 1;
    }

    ThreatifyApp app;
    app.run();
    return 0;
}
