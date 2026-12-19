#include "SupabaseSync.h"

#include <fstream>
#include <iterator>
#include <sstream>
#include <windows.h>

namespace {
std::string jsonEscape(const std::string& value) {
    std::string out;
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '\\') out += "\\\\";
        else if (value[i] == '"') out += "\\\"";
        else if (value[i] == '\n') out += "\\n";
        else if (value[i] == '\r') out += "\\r";
        else out += value[i];
    }
    return out;
}

bool safeConfigValue(const std::string& value) {
    return value.find('"') == std::string::npos &&
           value.find('\n') == std::string::npos &&
           value.find('\r') == std::string::npos;
}

bool writeFile(const std::string& path, const std::string& content) {
    std::ofstream out(path.c_str(), std::ios::trunc);
    if (!out) return false;
    out << content;
    return out.good();
}
}

bool SupabaseSync::readConfig(std::string& url,
                              std::string& publishableKey) const {
    std::ifstream input("threatify.conf");
    if (!input) return false;
    std::string line;
    while (std::getline(input, line)) {
        size_t equal = line.find('=');
        if (equal == std::string::npos) continue;
        std::string key = line.substr(0, equal);
        std::string value = line.substr(equal + 1);
        if (key == "SUPABASE_URL") url = value;
        else if (key == "SUPABASE_PUBLISHABLE_KEY")
            publishableKey = value;
    }
    if (url.compare(0, 8, "https://") != 0 ||
        !safeConfigValue(url) || !safeConfigValue(publishableKey))
        return false;
    return !url.empty() && !publishableKey.empty();
}

bool SupabaseSync::runCurl(const std::string& configPath,
                           int& httpStatus) const {
    SECURITY_ATTRIBUTES attributes;
    attributes.nLength = sizeof(attributes);
    attributes.bInheritHandle = TRUE;
    attributes.lpSecurityDescriptor = NULL;
    HANDLE readPipe = NULL;
    HANDLE writePipe = NULL;
    if (!CreatePipe(&readPipe, &writePipe, &attributes, 0)) return false;
    if (!SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0)) {
        CloseHandle(readPipe);
        CloseHandle(writePipe);
        return false;
    }

    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    ZeroMemory(&startup, sizeof(startup));
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = writePipe;
    startup.hStdError = writePipe;
    ZeroMemory(&process, sizeof(process));

    std::string command =
        "C:\\Windows\\System32\\curl.exe --config " + configPath;
    char commandLine[512] = {};
    command.copy(commandLine, sizeof(commandLine) - 1);
    if (!CreateProcessA(NULL, commandLine, NULL, NULL, TRUE, 0,
                        NULL, NULL, &startup, &process)) {
        CloseHandle(readPipe);
        CloseHandle(writePipe);
        return false;
    }
    CloseHandle(writePipe);

    char buffer[128] = {};
    std::string output;
    DWORD bytesRead = 0;
    while (ReadFile(readPipe, buffer, sizeof(buffer) - 1,
                    &bytesRead, NULL) && bytesRead > 0) {
        buffer[bytesRead] = '\0';
        output += buffer;
    }
    CloseHandle(readPipe);
    WaitForSingleObject(process.hProcess, INFINITE);
    DWORD exitCode = 0;
    if (!GetExitCodeProcess(process.hProcess, &exitCode) ||
        exitCode != 0) {
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return false;
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);

    std::istringstream status(output);
    status >> httpStatus;
    return !status.fail();
}

bool SupabaseSync::signIn(const std::string& email,
                          const std::string& password) {
    accessToken_.clear();
    std::string url, key;
    if (!readConfig(url, key)) return false;

    std::string body = "{\"email\":\"" + jsonEscape(email) +
                       "\",\"password\":\"" + jsonEscape(password) + "\"}";
    if (!writeFile("data\\auth-body.json", body)) return false;

    std::string config =
        "url = \"" + url + "/auth/v1/token?grant_type=password\"\n"
        "request = \"POST\"\n"
        "header = \"apikey: " + key + "\"\n"
        "header = \"Content-Type: application/json\"\n"
        "data-binary = \"@data\\auth-body.json\"\n"
        "output = \"data\\auth-response.json\"\n"
        "write-out = \"%{http_code}\"\n"
        "silent\nshow-error\n";
    if (!writeFile("data\\curl.conf", config)) return false;

    int status = 0;
    if (!runCurl("data\\curl.conf", status) || status < 200 || status >= 300)
        return false;

    std::ifstream response("data\\auth-response.json");
    std::string responseText((std::istreambuf_iterator<char>(response)),
                             std::istreambuf_iterator<char>());
    std::string marker = "\"access_token\":\"";
    size_t start = responseText.find(marker);
    if (start == std::string::npos) return false;
    start += marker.size();
    size_t end = responseText.find('"', start);
    if (end == std::string::npos) return false;
    accessToken_ = responseText.substr(start, end - start);
    return !accessToken_.empty();
}

bool SupabaseSync::sync(const ReportManager& reports) {
    if (accessToken_.empty()) return false;
    std::string url, key;
    if (!readConfig(url, key)) return false;

    std::string body = "[";
    bool first = true;
    for (IncidentReport* report = reports.head(); report;
         report = report->next) {
        if (report->synced) continue;
        if (!first) body += ",";
        first = false;
        body += "{\"local_id\":" + std::to_string(report->id) +
                ",\"category\":\"" + jsonEscape(report->category) +
                "\",\"description\":\"" + jsonEscape(report->description) +
                "\",\"indicators\":[";
        for (int i = 0; i < report->indicatorCount; ++i) {
            if (i) body += ",";
            body += "\"" + jsonEscape(report->indicators[i]) + "\"";
        }
        body += "],\"score\":" + std::to_string(report->score) +
                ",\"risk_level\":\"" + jsonEscape(report->riskLevel) +
                "\",\"detected_at\":\"" + jsonEscape(report->dateTime) +
                "\"}";
    }
    body += "]";
    if (first) return true;
    if (!writeFile("data\\sync-body.json", body)) return false;

    std::string config =
        "url = \"" + url + "/rest/v1/incidents\"\n"
        "request = \"POST\"\n"
        "header = \"apikey: " + key + "\"\n"
        "header = \"Authorization: Bearer " + accessToken_ + "\"\n"
        "header = \"Content-Type: application/json\"\n"
        "header = \"Prefer: resolution=ignore-duplicates\"\n"
        "data-binary = \"@data\\sync-body.json\"\n"
        "output = \"data\\sync-response.json\"\n"
        "write-out = \"%{http_code}\"\n"
        "silent\nshow-error\n";
    if (!writeFile("data\\curl.conf", config)) return false;

    int status = 0;
    if (!runCurl("data\\curl.conf", status) || status < 200 || status >= 300)
        return false;
    return true;
}

bool SupabaseSync::isSignedIn() const {
    return !accessToken_.empty();
}
