// Tiny test harness: no framework, one file, prints PASS/FAIL and a score.
#include <iostream>
#include <fstream>
#include <sstream>
#include "lookalike.h"
using namespace std;

int passed = 0, failed = 0;
#define CHECK(cond, msg) do { if (cond) passed++; else { failed++; cout << "FAIL: " << msg << "\n"; } } while (0)

int main() {
    // Unit tests: the algorithm itself
    CHECK(editDistance("kitten", "sitting") == 3, "kitten/sitting = 3");
    CHECK(editDistance("", "abc") == 3, "empty vs abc = 3");
    CHECK(editDistance("same", "same") == 0, "identical = 0");
    CHECK(extractHost("HTTPS://www.PayPal.com/login") == "paypal.com", "host lowercased, www stripped");
    CHECK(extractHost("http://google.com@evil.ru/x") == "evil.ru", "@ trick resolves to real host");
    CHECK(extractHost("paypa1.com:8080/a") == "paypa1.com", "port stripped");

    // Labelled data set: file of "label url", label 1 = should flag, 0 = should not
    ifstream in("urls_labelled.txt");
    int tp = 0, fp = 0, tn = 0, fn = 0; string line;
    while (getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        istringstream ss(line); int label; string url; ss >> label >> url;
        bool got = checkLookalike(url).flagged;
        if (got && label) tp++; else if (got && !label) { fp++; cout << "  false alarm: " << url << "\n"; }
        else if (!got && !label) tn++; else { fn++; cout << "  missed: " << url << "\n"; }
    }
    cout << "\nUnit tests: " << passed << " passed, " << failed << " failed\n";
    cout << "Data set: TP=" << tp << " FP=" << fp << " TN=" << tn << " FN=" << fn << "\n";
    if (tp + fp) cout << "Precision " << 100 * tp / (tp + fp) << "%  ";
    if (tp + fn) cout << "Recall " << 100 * tp / (tp + fn) << "%\n";
    return failed ? 1 : 0;
}
