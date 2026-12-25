#pragma once
#include <cstdint>
#include <memory>
#include <regex>
#include <string>
#include <vector>

struct YaraMatch {
    std::wstring rule;
    std::wstring severity;
    std::wstring category;
    std::wstring game;
    std::wstring description;
    std::wstring matchedString;
    std::wstring filePath;
};

class YaraEngine {
public:
    YaraEngine();
    void LoadBuiltinRules();
    bool LoadRuleFile(const std::wstring& path);
    bool LoadRuleDir(const std::wstring& dir);
    size_t RuleCount() const { return rules_.size(); }
    std::vector<YaraMatch> ScanFile(const std::wstring& path) const;
    std::vector<YaraMatch> ScanBytes(const std::vector<unsigned char>& data, const std::wstring& path = L"") const;

private:
    struct Pattern {
        std::wstring id;
        std::vector<unsigned char> bytes;
        std::vector<int> hex;
        std::string regexSource;
        std::shared_ptr<std::regex> re;
        bool regexValid = false;
        bool isHex = false;
        bool isRegex = false;
        bool nocase = false;
        bool wide = false;
        bool ascii = true;
        bool fullword = false;
        bool isPrivate = false;
        bool skipMatch = false;
    };
    struct Rule {
        std::wstring name;
        std::wstring severity = L"Medium";
        std::wstring category = L"YARA";
        std::wstring game = L"All Games";
        std::wstring description;
        std::vector<Pattern> patterns;
        std::wstring condition;
    };
    struct CondParser;
    std::vector<Rule> rules_;
    bool ParseRulesText(const std::string& text);
    bool Evaluate(const Rule& rule, const std::vector<unsigned char>& data,
                  const std::vector<unsigned char>& lowerData, std::wstring& outMatched) const;
    static bool FindNextMatch(const Pattern& p, const std::vector<unsigned char>& data,
                              const std::vector<unsigned char>& lowerData, size_t from,
                              size_t& outPos, size_t& outLen);
    static bool MatchPattern(const Pattern& p, const std::vector<unsigned char>& data,
                             const std::vector<unsigned char>& lowerData, size_t& outPos);
};
