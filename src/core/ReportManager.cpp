#include "ReportManager.h"

#include <ctime>
#include <fstream>
#include <iostream>
#include <sstream>

namespace {
std::string lowerText(std::string value) {
    for (size_t i = 0; i < value.size(); ++i)
        if (value[i] >= 'A' && value[i] <= 'Z')
            value[i] = static_cast<char>(value[i] + 32);
    return value;
}
}

ReportManager::ReportManager() : head_(0), tail_(0), nextId_(1) {}

ReportManager::~ReportManager() { clear(); }

int ReportManager::addReport(const std::string& category,
                             const std::string& description,
                             const std::string indicators[],
                             int indicatorCount,
                             int score,
                             const std::string& riskLevel) {
    IncidentReport* node = new IncidentReport;
    node->id = nextId_++;
    node->category = category;
    node->description = description;
    node->indicatorCount = indicatorCount < 0 ? 0 :
        (indicatorCount > 10 ? 10 : indicatorCount);
    for (int i = 0; i < node->indicatorCount; ++i)
        node->indicators[i] = indicators[i];
    node->score = score;
    node->riskLevel = riskLevel;
    node->synced = false;
    node->next = 0;

    std::time_t now = std::time(0);
    char buffer[32] = {};
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S",
                  std::localtime(&now));
    node->dateTime = buffer;

    if (!tail_) head_ = node;
    else tail_->next = node;
    tail_ = node;
    return node->id;
}

IncidentReport* ReportManager::findById(int id) const {
    for (IncidentReport* p = head_; p; p = p->next)
        if (p->id == id) return p;
    return 0;
}

IncidentReport* ReportManager::findByKeyword(const std::string& keyword) const {
    for (IncidentReport* p = head_; p; p = p->next) {
        if (p->category.find(keyword) != std::string::npos ||
            p->description.find(keyword) != std::string::npos)
            return p;
        for (int i = 0; i < p->indicatorCount; ++i)
            if (p->indicators[i].find(keyword) != std::string::npos)
                return p;
    }
    return 0;
}

int ReportManager::searchAll(const std::string& keyword, int ids[],
                             int max) const {
    std::string needle = lowerText(keyword);
    int found = 0;
    for (IncidentReport* p = head_; p && found < max; p = p->next) {
        bool match = lowerText(p->category).find(needle) != std::string::npos ||
                     lowerText(p->description).find(needle) != std::string::npos ||
                     lowerText(p->riskLevel).find(needle) != std::string::npos;
        for (int i = 0; i < p->indicatorCount && !match; ++i)
            if (lowerText(p->indicators[i]).find(needle) != std::string::npos)
                match = true;
        if (match) ids[found++] = p->id;
    }
    return found;
}

bool ReportManager::deleteById(int id) {
    IncidentReport* previous = 0;
    IncidentReport* current = head_;
    while (current && current->id != id) {
        previous = current;
        current = current->next;
    }
    if (!current) return false;
    if (previous) previous->next = current->next;
    else head_ = current->next;
    if (current == tail_) tail_ = previous;
    current->next = 0;
    deleted_.push(*current);
    delete current;
    return true;
}

bool ReportManager::undoLastDelete() {
    IncidentReport removed;
    if (!deleted_.pop(removed)) return false;
    IncidentReport* node = new IncidentReport(removed);
    node->next = 0;
    if (!tail_) head_ = node;
    else tail_->next = node;
    tail_ = node;
    if (node->id >= nextId_) nextId_ = node->id + 1;
    return true;
}

void ReportManager::sortByRiskThenId() {
    bool swapped;
    do {
        swapped = false;
        for (IncidentReport* p = head_; p && p->next; p = p->next) {
            int left = p->riskLevel == "High" ? 3 :
                       p->riskLevel == "Medium" ? 2 :
                       p->riskLevel == "Low" ? 1 : 0;
            int right = p->next->riskLevel == "High" ? 3 :
                        p->next->riskLevel == "Medium" ? 2 :
                        p->next->riskLevel == "Low" ? 1 : 0;
            if (left < right || (left == right && p->id > p->next->id)) {
                IncidentReport leftData = *p;
                IncidentReport rightData = *p->next;
                IncidentReport* rightNode = p->next;
                IncidentReport* afterRight = rightNode->next;
                *p = rightData;
                p->next = rightNode;
                *rightNode = leftData;
                rightNode->next = afterRight;
                swapped = true;
            }
        }
    } while (swapped);
}

void ReportManager::sortById() {
    bool swapped;
    do {
        swapped = false;
        for (IncidentReport* p = head_; p && p->next; p = p->next) {
            if (p->id > p->next->id) {
                IncidentReport leftData = *p;
                IncidentReport rightData = *p->next;
                IncidentReport* rightNode = p->next;
                IncidentReport* afterRight = rightNode->next;
                *p = rightData;
                p->next = rightNode;
                *rightNode = leftData;
                rightNode->next = afterRight;
                swapped = true;
            }
        }
    } while (swapped);
}

void ReportManager::clear() {
    while (head_) {
        IncidentReport* next = head_->next;
        delete head_;
        head_ = next;
    }
    tail_ = 0;
    nextId_ = 1;
}

void ReportManager::printSummary() const {
    int clean = 0, low = 0, medium = 0, high = 0;
    IncidentReport* highest = 0;
    for (IncidentReport* p = head_; p; p = p->next) {
        if (p->riskLevel == "Clean") ++clean;
        else if (p->riskLevel == "Low") ++low;
        else if (p->riskLevel == "Medium") ++medium;
        else if (p->riskLevel == "High") ++high;
        if (!highest || p->score > highest->score) highest = p;
    }
    std::cout << "Reports: Clean=" << clean << " Low=" << low
              << " Medium=" << medium << " High=" << high << "\n";
    if (highest)
        std::cout << "Highest-risk report: #" << highest->id << " "
                  << highest->category << " (" << highest->riskLevel << ")\n";
}

int ReportManager::count() const {
    int result = 0;
    for (IncidentReport* p = head_; p; p = p->next) ++result;
    return result;
}

IncidentReport* ReportManager::head() const { return head_; }

std::string ReportManager::escapeField(const std::string& value) {
    std::string out;
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '\\') out += "\\\\";
        else if (value[i] == '|') out += "\\p";
        else if (value[i] == '\n') out += "\\n";
        else if (value[i] == '\r') out += "\\r";
        else out += value[i];
    }
    return out;
}

bool ReportManager::unescapeField(const std::string& value,
                                  std::string& output) {
    output.clear();
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] != '\\') { output += value[i]; continue; }
        if (++i >= value.size()) return false;
        if (value[i] == '\\') output += '\\';
        else if (value[i] == 'p') output += '|';
        else if (value[i] == 'n') output += '\n';
        else if (value[i] == 'r') output += '\r';
        else return false;
    }
    return true;
}

bool ReportManager::save(const std::string& path) const {
    std::ofstream out(path.c_str(), std::ios::trunc);
    if (!out) return false;
    for (IncidentReport* p = head_; p; p = p->next) {
        out << p->id << "|" << escapeField(p->category) << "|"
            << escapeField(p->description) << "|" << p->indicatorCount;
        for (int i = 0; i < p->indicatorCount; ++i)
            out << "|" << escapeField(p->indicators[i]);
        out << "|" << p->score << "|" << escapeField(p->riskLevel)
            << "|" << escapeField(p->dateTime) << "|" << (p->synced ? 1 : 0)
            << "\n";
    }
    return out.good();
}

bool ReportManager::load(const std::string& path) {
    std::ifstream in(path.c_str());
    if (!in) return false;
    clear();
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream parts(line);
        std::string field;
        // 8 fixed fields + up to 10 indicators
        const int MAX_FIELDS = 18;
        std::string fields[MAX_FIELDS];
        int count = 0;
        while (count < MAX_FIELDS && std::getline(parts, field, '|'))
            fields[count++] = field;
        if (count < 8) continue;
        int indicatorCount = 0;
        std::istringstream(fields[3]) >> indicatorCount;
        if (indicatorCount < 0 || indicatorCount > 10 ||
            count != 8 + indicatorCount) continue;
        std::string category, description, risk, date;
        if (!unescapeField(fields[1], category) ||
            !unescapeField(fields[2], description) ||
            !unescapeField(fields[5 + indicatorCount], risk) ||
            !unescapeField(fields[6 + indicatorCount], date))
            continue;
        std::string indicators[10];
        bool valid = true;
        for (int i = 0; i < indicatorCount; ++i)
            if (!unescapeField(fields[4 + i], indicators[i])) valid = false;
        if (!valid) continue;
        int id = 0, score = 0, synced = 0;
        std::istringstream(fields[0]) >> id;
        std::istringstream(fields[4 + indicatorCount]) >> score;
        std::istringstream(fields[7 + indicatorCount]) >> synced;
        if (id <= 0) continue;
        IncidentReport* node = new IncidentReport;
        node->id = id;
        node->category = category;
        node->description = description;
        node->indicatorCount = indicatorCount;
        for (int i = 0; i < indicatorCount; ++i)
            node->indicators[i] = indicators[i];
        node->score = score;
        node->riskLevel = risk;
        node->dateTime = date;
        node->synced = synced != 0;
        node->next = 0;
        if (!tail_) head_ = node;
        else tail_->next = node;
        tail_ = node;
        if (id >= nextId_) nextId_ = id + 1;
    }
    return true;
}

void ReportManager::markAllSynced() {
    for (IncidentReport* p = head_; p; p = p->next)
        p->synced = true;
}
