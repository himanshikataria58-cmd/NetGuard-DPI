#include "rule_config.h"
#include <fstream>
#include <sstream>
#include <iostream>
#include <algorithm>
#include <cctype>

namespace NetGuard {

std::string RuleConfigLoader::trim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        start++;
    }

    if (start == s.size()) {
        return "";  // the whole string was whitespace
    }

    size_t end = s.size() - 1;
    while (end > start && std::isspace(static_cast<unsigned char>(s[end]))) {
        end--;
    }

    return s.substr(start, end - start + 1);
}

bool RuleConfigLoader::parseLine(const std::string& raw_line, ConfigRule& out) {
    std::string line = trim(raw_line);

    // Skip blank lines and comments
    if (line.empty() || line[0] == '#') {
        return false;
    }

    // Split into "KEYWORD value" on the first whitespace
    std::istringstream ss(line);
    std::string keyword;
    ss >> keyword;

    std::string value;
    std::getline(ss, value);
    value = trim(value);

    if (value.empty()) {
        std::cerr << "[RuleConfig] Warning: line has no value, skipping: "
                  << raw_line << "\n";
        return false;
    }

    if (keyword == "BLOCK_IP") {
        out.type = RuleType::BLOCK_IP;
    } else if (keyword == "BLOCK_APP") {
        out.type = RuleType::BLOCK_APP;
    } else if (keyword == "BLOCK_DOMAIN") {
        out.type = RuleType::BLOCK_DOMAIN;
    } else {
        std::cerr << "[RuleConfig] Warning: unknown keyword, skipping: "
                  << keyword << "\n";
        return false;
    }

    out.value = value;
    return true;
}

bool RuleConfigLoader::loadFromFile(const std::string& filename) {
    std::ifstream file(filename);
    if (!file.is_open()) {
        std::cerr << "[RuleConfig] Error: could not open file: " << filename << "\n";
        return false;
    }

       // Detect and skip a UTF-8 byte-order mark (BOM) if present.
    // Some editors/tools (e.g. PowerShell's Out-File) write one at
    // the start of the file; without this, it corrupts the first line.
    char bom_check[3] = {0};
    file.read(bom_check, 3);
    bool has_bom = (static_cast<unsigned char>(bom_check[0]) == 0xEF &&
                     static_cast<unsigned char>(bom_check[1]) == 0xBB &&
                     static_cast<unsigned char>(bom_check[2]) == 0xBF);
    if (!has_bom) {
        file.clear();
        file.seekg(0);  // not a BOM — rewind to the real start
    }

    rules_.clear();
    std::string line;
    int line_number = 0;
    int rules_loaded = 0;

    while (std::getline(file, line)) {
        line_number++;

        ConfigRule rule;
        if (parseLine(line, rule)) {
            rules_.push_back(rule);
            rules_loaded++;
        }
    }

    std::cout << "[RuleConfig] Loaded " << rules_loaded
              << " rule(s) from " << filename << "\n";

    return true;
}

} // namespace NetGuard