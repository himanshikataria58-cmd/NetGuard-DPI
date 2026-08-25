#ifndef NETGUARD_RULE_CONFIG_H
#define NETGUARD_RULE_CONFIG_H

#include <string>
#include <vector>

namespace NetGuard {

// The three kinds of rule a config file line can express
enum class RuleType {
    BLOCK_IP,
    BLOCK_APP,
    BLOCK_DOMAIN
};

// One parsed rule: a type plus the value that goes with it
// e.g. RuleType::BLOCK_DOMAIN, "youtube.com"
struct ConfigRule {
    RuleType type;
    std::string value;
};

// Reads a rules.conf-style file and produces a list of ConfigRule.
// Does not apply the rules itself — just parses the file.
class RuleConfigLoader {
public:
    // Returns true if the file was opened and read successfully.
    // On success, parsed rules are available via getRules().
    // Malformed individual lines are skipped with a warning printed
    // to stderr; they do not cause the whole load to fail.
    bool loadFromFile(const std::string& filename);

    const std::vector<ConfigRule>& getRules() const { return rules_; }

private:
    std::vector<ConfigRule> rules_;

    // Parses one line. Returns true and fills `out` if the line
    // contained a valid rule. Returns false for blank lines,
    // comment lines, or lines that couldn't be understood.
    static bool parseLine(const std::string& line, ConfigRule& out);

    // Removes leading/trailing whitespace from a string
    static std::string trim(const std::string& s);
};

} // namespace NetGuard

#endif // NETGUARD_RULE_CONFIG_H