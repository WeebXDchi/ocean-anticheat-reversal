#include "yara_engine.h"
#include "util.h"
#include <windows.h>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <sstream>
#include <vector>

namespace {

std::string TrimAscii(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (unsigned char)s[a] <= 0x20) ++a;
    while (b > a && (unsigned char)s[b - 1] <= 0x20) --b;
    return s.substr(a, b - a);
}

std::string LowerAscii(std::string s) {
    for (auto& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

std::string UnescapeYara(const std::string& in) {
    std::string out;
    for (size_t i = 0; i < in.size(); ++i) {
        char c = in[i];
        if (c == '\\' && i + 1 < in.size()) {
            char n = in[++i];
            switch (n) {
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case '\\': out.push_back('\\'); break;
            case '"': out.push_back('"'); break;
            case 'x':
                if (i + 2 < in.size() && std::isxdigit((unsigned char)in[i + 1]) && std::isxdigit((unsigned char)in[i + 2])) {
                    auto hv = [](char h) { return (int)(h <= '9' ? h - '0' : (std::tolower((unsigned char)h) - 'a' + 10)); };
                    out.push_back((char)((hv(in[i + 1]) << 4) | hv(in[i + 2])));
                    i += 2;
                }
                break;
            default: out.push_back(n); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return out;
}

// Strips // and /* */ comments while preserving double-quoted strings and
// /regex/ literals. YARA does not use '/' as an arithmetic operator, so a
// lone '/' outside quotes/comments starts a regex literal.
std::string StripComments(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    size_t i = 0, n = in.size();
    while (i < n) {
        char c = in[i];
        if (c == '"') {
            out.push_back(c);
            ++i;
            while (i < n) {
                char d = in[i];
                if (d == '\n') { out.push_back(d); ++i; break; }
                out.push_back(d);
                ++i;
                if (d == '\\' && i < n) {
                    out.push_back(in[i]);
                    ++i;
                    continue;
                }
                if (d == '"') break;
            }
            continue;
        }
        if (c == '/' && i + 1 < n && in[i + 1] == '/') {
            i += 2;
            while (i < n && in[i] != '\n') ++i;
            if (i < n) { out.push_back('\n'); ++i; }
            continue;
        }
        if (c == '/' && i + 1 < n && in[i + 1] == '*') {
            i += 2;
            while (i + 1 < n && !(in[i] == '*' && in[i + 1] == '/')) ++i;
            if (i + 1 < n) i += 2;
            else { i = n; break; }
            continue;
        }
        if (c == '/') {
            out.push_back(c);
            ++i;
            bool inClass = false;
            while (i < n) {
                char d = in[i];
                if (d == '\n') break;
                out.push_back(d);
                ++i;
                if (d == '\\' && i < n) {
                    out.push_back(in[i]);
                    ++i;
                    continue;
                }
                if (d == '[') inClass = true;
                else if (d == ']') inClass = false;
                else if (d == '/' && !inClass) break;
            }
            continue;
        }
        out.push_back(c);
        ++i;
    }
    return out;
}

std::vector<std::string> SplitLines(const std::string& s) {
    std::vector<std::string> lines;
    std::string cur;
    for (char c : s) {
        if (c == '\r') continue;
        if (c == '\n') { lines.push_back(cur); cur.clear(); }
        else cur.push_back(c);
    }
    if (!cur.empty()) lines.push_back(cur);
    return lines;
}

bool ReadFileBytes(const std::wstring& path, std::vector<unsigned char>& out, size_t maxBytes) {
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0) { CloseHandle(h); return false; }
    if ((unsigned long long)sz.QuadPart > maxBytes) { CloseHandle(h); return false; }
    out.resize((size_t)sz.QuadPart);
    size_t off = 0;
    bool ok = true;
    while (off < out.size()) {
        DWORD rd = 0;
        DWORD chunk = (DWORD)std::min<size_t>(out.size() - off, 1024 * 1024);
        if (!ReadFile(h, out.data() + off, chunk, &rd, nullptr) || rd == 0) { ok = false; break; }
        off += rd;
    }
    CloseHandle(h);
    if (!ok) out.clear();
    return ok;
}

bool IsWordChar(unsigned char c) {
    return std::isalnum(c) != 0 || c == '_';
}

bool IsAsciiDigitW(wchar_t c) { return c >= L'0' && c <= L'9'; }
bool IsAsciiAlphaW(wchar_t c) { return (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z'); }
bool IsAsciiAlnumW(wchar_t c) { return IsAsciiDigitW(c) || IsAsciiAlphaW(c) || c == L'_'; }
bool IsSpaceW(wchar_t c) { return c == L' ' || c == L'\t' || c == L'\r' || c == L'\n' || c == L'\f' || c == L'\v'; }
wchar_t LowerW(wchar_t c) { return (c >= L'A' && c <= L'Z') ? (wchar_t)(c - L'A' + L'a') : c; }

// Finds the closing quote of a double-quoted literal starting at openPos.
bool FindClosingQuote(const std::string& s, size_t openPos, size_t& closePos) {
    for (size_t i = openPos + 1; i < s.size(); ++i) {
        if (s[i] == '\\') { ++i; continue; }
        if (s[i] == '"') { closePos = i; return true; }
    }
    return false;
}

// Finds the closing '/' of a /regex/ literal starting at openPos.
bool FindRegexEnd(const std::string& s, size_t openPos, size_t& closePos) {
    bool inClass = false;
    for (size_t i = openPos + 1; i < s.size(); ++i) {
        char c = s[i];
        if (c == '\\') { if (i + 1 < s.size()) ++i; continue; }
        if (c == '[') { inClass = true; continue; }
        if (c == ']') { inClass = false; continue; }
        if (c == '/' && !inClass) { closePos = i; return true; }
    }
    return false;
}

// Finds a character outside of double-quoted strings (used to spot rule '}').
size_t FindOutsideQuote(const std::string& s, char target) {
    size_t i = 0;
    while (i < s.size()) {
        if (s[i] == '"') {
            size_t q = 0;
            if (FindClosingQuote(s, i, q)) { i = q + 1; continue; }
            return std::string::npos;
        }
        if (s[i] == target) return i;
        ++i;
    }
    return std::string::npos;
}

// Finds the "rule" keyword at the start of a declaration, allowing the
// optional YARA 'private' and 'global' rule modifiers before it.
size_t FindRuleKeyword(const std::string& line) {
    size_t p = 0;
    while (p < line.size()) {
        while (p < line.size() && std::isspace((unsigned char)line[p])) ++p;
        if (p >= line.size()) break;
        size_t e = p;
        while (e < line.size() && (std::isalnum((unsigned char)line[e]) || line[e] == '_')) ++e;
        std::string w = LowerAscii(line.substr(p, e - p));
        if (w == "private" || w == "global") { p = e; continue; }
        if (w == "rule") {
            size_t q = e;
            if (q >= line.size() || !std::isspace((unsigned char)line[q])) break;
            while (q < line.size() && std::isspace((unsigned char)line[q])) ++q;
            if (q < line.size() && (std::isalnum((unsigned char)line[q]) || line[q] == '_')) return p;
            break;
        }
        break;
    }
    return std::string::npos;
}

// Rejects regexes with backreferences or nested unbounded quantifiers. This
// is a small guard against catastrophic backtracking in std::regex when
// loading untrusted third-party rule files.
bool IsRegexTooComplex(const std::string& src) {
    if (src.empty() || src.size() > 512) return true;
    for (size_t i = 0; i < src.size(); ++i) {
        if (src[i] == '\\' && i + 1 < src.size()) {
            char n = src[i + 1];
            if (n >= '1' && n <= '9') return true;
            ++i;
        }
    }
    std::vector<bool> hasQuant;
    std::vector<bool> hasAlt;
    bool inClass = false;
    for (size_t i = 0; i < src.size(); ++i) {
        char c = src[i];
        if (c == '\\') { ++i; continue; }
        if (inClass) { if (c == ']') inClass = false; continue; }
        if (c == '[') { inClass = true; continue; }
        if (c == '(') { hasQuant.push_back(false); hasAlt.push_back(false); continue; }
        if (c == '|') { if (!hasAlt.empty()) hasAlt.back() = true; continue; }
        if (c == ')') {
            bool q = !hasQuant.empty() && hasQuant.back();
            bool a = !hasAlt.empty() && hasAlt.back();
            if (!hasQuant.empty()) hasQuant.pop_back();
            if (!hasAlt.empty()) hasAlt.pop_back();
            if (q && i + 1 < src.size() && (src[i + 1] == '+' || src[i + 1] == '*' || src[i + 1] == '{' || src[i + 1] == '?')) return true;
            if (a && i + 1 < src.size() && (src[i + 1] == '+' || src[i + 1] == '*' || src[i + 1] == '{')) return true;
            if ((q || a) && !hasQuant.empty()) {
                hasQuant.back() = true;
                if (!hasAlt.empty()) hasAlt.back() = true;
            }
            continue;
        }
        if (c == '+' || c == '*' || c == '{') {
            if (!hasQuant.empty()) hasQuant.back() = true;
        } else if (c == '?') {
            char prev = i > 0 ? src[i - 1] : '\0';
            if (prev != '(' && !hasQuant.empty()) hasQuant.back() = true;
        }
    }
    return false;
}

} // namespace

YaraEngine::YaraEngine() {}

void YaraEngine::LoadBuiltinRules() {
    static const char* kBuiltin = R"YARA(
rule Wurst_Client {
  meta:
    severity = "High"
    category = "YARA"
    game = "Minecraft"
    description = "Wurst cheat client class references"
  strings:
    $a = "net/wurstclient" nocase
    $b = "WurstClient" nocase
  condition:
    any of them
}
rule Meteor_Client {
  meta:
    severity = "High"
    category = "YARA"
    game = "Minecraft"
    description = "Meteor cheat client references"
  strings:
    $a = "meteor-client" nocase
    $b = "meteorclient" nocase
    $c = "meteor/client" nocase
  condition:
    any of them
}
rule LiquidBounce_Client {
  meta:
    severity = "High"
    category = "YARA"
    game = "Minecraft"
    description = "LiquidBounce cheat client references"
  strings:
    $a = "liquidbounce" nocase
    $b = "ccbluex/liquidbounce" nocase
  condition:
    any of them
}
rule Aristois_Client {
  meta:
    severity = "High"
    category = "YARA"
    game = "Minecraft"
    description = "Aristois cheat client references"
  strings:
    $a = "me/aristois" nocase
    $b = "aristoisclient" nocase
  condition:
    any of them
}
rule RusherHack_Client {
  meta:
    severity = "High"
    category = "YARA"
    game = "Minecraft"
    description = "RusherHack cheat client references"
  strings:
    $a = "rusherhack" nocase
  condition:
    any of them
}
rule Seppuku_Client {
  meta:
    severity = "High"
    category = "YARA"
    game = "Minecraft"
    description = "Seppuku cheat client references"
  strings:
    $a = "seppuku/module" nocase
    $b = "seppuku/mixin" nocase
    $c = "seppukuhack" nocase
  condition:
    any of them
}
rule SalHack_Client {
  meta:
    severity = "High"
    category = "YARA"
    game = "Minecraft"
    description = "SalHack cheat client references"
  strings:
    $a = "salhack" nocase
  condition:
    any of them
}
rule BleachHack_Client {
  meta:
    severity = "High"
    category = "YARA"
    game = "Minecraft"
    description = "BleachHack cheat client references"
  strings:
    $a = "bleachhack" nocase
  condition:
    any of them
}
rule Impact_Client {
  meta:
    severity = "High"
    category = "YARA"
    game = "Minecraft"
    description = "Impact cheat client references"
  strings:
    $a = "impactclient" nocase
    $b = "com/impactclient" nocase
  condition:
    any of them
}
rule Future_Client {
  meta:
    severity = "High"
    category = "YARA"
    game = "Minecraft"
    description = "Future cheat client references"
  strings:
    $a = "futureclient" nocase
    $b = "future client" nocase
  condition:
    any of them
}
rule XRay_Artifact {
  meta:
    severity = "Medium"
    category = "YARA"
    game = "Minecraft"
    description = "X-Ray cheat artifact reference"
  strings:
    $a = "xray" nocase
    $b = "x-ray" nocase
  condition:
    any of them
}
rule Credential_Dumping_Tool {
  meta:
    severity = "High"
    category = "YARA"
    game = "All Games"
    description = "Credential dumping tool command strings"
  strings:
    $a = "sekurlsa::logonpasswords" nocase
    $b = "lsadump::sam" nocase
    $c = "mimikatz" nocase
  condition:
    any of them
}
rule AMSI_Or_ETW_Tampering {
  meta:
    severity = "High"
    category = "YARA"
    game = "All Games"
    description = "AMSI / ETW bypass strings"
  strings:
    $a = "amsiInitFailed" nocase
    $b = "AmsiScanBuffer" nocase
    $c = "EtwEventWrite" nocase
  condition:
    all of them
}
rule Remote_Injection_APIs {
  meta:
    severity = "High"
    category = "YARA"
    game = "All Games"
    description = "Remote process injection API import strings"
  strings:
    $a = "VirtualAllocEx"
    $b = "WriteProcessMemory"
    $c = "CreateRemoteThread"
    $d = "NtUnmapViewOfSection"
  condition:
    3 of them
}
)YARA";
    ParseRulesText(kBuiltin);
}

bool YaraEngine::LoadRuleDir(const std::wstring& dir) {
    if (dir.empty()) return false;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return false;
    bool any = false;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::wstring name = util::Lower(fd.cFileName);
        if (name.size() < 4) continue;
        std::wstring ext = name.substr(name.rfind(L'.'));
        if (ext != L".yar" && ext != L".yara") continue;
        if (LoadRuleFile(dir + L"\\" + fd.cFileName)) any = true;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return any;
}

bool YaraEngine::LoadRuleFile(const std::wstring& path) {
    std::vector<unsigned char> bytes;
    if (!ReadFileBytes(path, bytes, 256 * 1024)) return false;
    std::string text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    return ParseRulesText(text);
}

bool YaraEngine::ParseRulesText(const std::string& rawText) {
    std::string text = StripComments(rawText);
    if (text.size() >= 3 && (unsigned char)text[0] == 0xEF && (unsigned char)text[1] == 0xBB && (unsigned char)text[2] == 0xBF) text = text.substr(3);
    auto lines = SplitLines(text);
    enum class State { Idle, Meta, Strings, Condition };
    State st = State::Idle;
    Rule cur;
    bool inRule = false;
    bool any = false;
    auto finalize = [&]() {
        if (inRule && !cur.name.empty() && !cur.condition.empty()) {
            rules_.push_back(cur);
            any = true;
        }
        cur = Rule{};
        st = State::Idle;
        inRule = false;
    };
    for (auto& rawLine : lines) {
        std::string line = TrimAscii(rawLine);
        for (int guard = 0; guard < 16 && !line.empty(); ++guard) {
            if (!inRule) {
                size_t rp = FindRuleKeyword(line);
                if (rp == std::string::npos) break;
                std::string rest = TrimAscii(line.substr(rp + 4));
                size_t brace = rest.find('{');
                std::string head = brace == std::string::npos ? rest : rest.substr(0, brace);
                size_t colon = head.find(':');
                std::string namePart = TrimAscii(colon == std::string::npos ? head : head.substr(0, colon));
                size_t ne = 0;
                while (ne < namePart.size() && (std::isalnum((unsigned char)namePart[ne]) || namePart[ne] == '_')) ++ne;
                std::string name = namePart.substr(0, ne);
                if (name.empty()) break;
                cur = Rule{};
                cur.name = util::Widen(name);
                inRule = true;
                st = State::Idle;
                if (brace == std::string::npos) break;
                line = TrimAscii(rest.substr(brace + 1));
                continue;
            }

            if (line[0] == '}') {
                finalize();
                line = TrimAscii(line.substr(1));
                continue;
            }

            // Recover from an unterminated previous rule block: a new rule
            // declaration at the start of a line closes the broken one.
            if (FindRuleKeyword(line) != std::string::npos) {
                finalize();
                continue;
            }

            if (line.compare(0, 5, "meta:") == 0) {
                st = State::Meta;
                line = TrimAscii(line.substr(5));
                if (line.empty()) break;
            } else if (line.compare(0, 8, "strings:") == 0) {
                st = State::Strings;
                line = TrimAscii(line.substr(8));
                if (line.empty()) break;
            } else if (line.compare(0, 10, "condition:") == 0) {
                st = State::Condition;
                line = TrimAscii(line.substr(10));
                if (line.empty()) break;
            }

            if (st == State::Meta) {
                size_t close = FindOutsideQuote(line, '}');
                std::string part = close == std::string::npos ? line : TrimAscii(line.substr(0, close));
                size_t eq = part.find('=');
                if (eq != std::string::npos) {
                    std::string key = LowerAscii(TrimAscii(part.substr(0, eq)));
                    std::string val = TrimAscii(part.substr(eq + 1));
                    if (!val.empty() && val.front() == '"') {
                        size_t q = 0;
                        if (FindClosingQuote(val, 0, q)) val = val.substr(1, q - 1);
                        else val = val.substr(1);
                    }
                    std::wstring wval = util::Widen(UnescapeYara(val));
                    if (key == "severity") cur.severity = wval;
                    else if (key == "category") cur.category = wval;
                    else if (key == "game") cur.game = wval;
                    else if (key == "description") cur.description = wval;
                }
                if (close != std::string::npos) {
                    line = TrimAscii(line.substr(close + 1));
                    finalize();
                    continue;
                }
                break;
            } else if (st == State::Strings) {
                size_t eq = line.find('=');
                if (eq == std::string::npos || line[0] != '$') break;
                std::string id = TrimAscii(line.substr(0, eq));
                std::string rhs = TrimAscii(line.substr(eq + 1));
                if (id.empty() || rhs.empty()) break;
                Pattern p;
                p.id = util::Widen(id);
                std::string tail;
                bool parsed = false;
                if (rhs[0] == '"') {
                    size_t q = 0;
                    if (!FindClosingQuote(rhs, 0, q)) break;
                    std::string lit = UnescapeYara(rhs.substr(1, q - 1));
                    p.bytes.assign(lit.begin(), lit.end());
                    tail = rhs.substr(q + 1);
                    parsed = true;
                } else if (rhs[0] == '{') {
                    size_t close = rhs.find('}', 1);
                    if (close == std::string::npos) break;
                    std::string inner = rhs.substr(1, close - 1);
                    p.isHex = true;
                    std::istringstream hs(inner);
                    std::string tok;
                    bool ok = true;
                    auto allHex = [](const std::string& t) {
                        for (char h : t) if (!std::isxdigit((unsigned char)h)) return false;
                        return !t.empty();
                    };
                    while (hs >> tok) {
                        if (tok == "??" || tok == "?") { p.hex.push_back(-1); continue; }
                        if (tok.find('?') != std::string::npos) { ok = false; break; }
                        if (tok.size() == 2 && allHex(tok)) {
                            p.hex.push_back((int)strtol(tok.c_str(), nullptr, 16));
                        } else if (tok.size() > 2 && tok.size() % 2 == 0 && allHex(tok)) {
                            for (size_t k = 0; k + 1 < tok.size(); k += 2) p.hex.push_back((int)strtol(tok.substr(k, 2).c_str(), nullptr, 16));
                        } else { ok = false; break; }
                    }
                    if (!ok || p.hex.empty()) break;
                    tail = rhs.substr(close + 1);
                    parsed = true;
                } else if (rhs[0] == '/') {
                    size_t close = 0;
                    if (!FindRegexEnd(rhs, 0, close)) break;
                    p.isRegex = true;
                    p.regexSource = rhs.substr(1, close - 1);
                    p.bytes.assign(p.regexSource.begin(), p.regexSource.end());
                    tail = rhs.substr(close + 1);
                    parsed = true;
                }
                if (!parsed) break;
                std::string lowTail = LowerAscii(tail);
                size_t condPos = std::string::npos;
                {
                    size_t search = 0;
                    while (true) {
                        size_t cp = lowTail.find("condition:", search);
                        if (cp == std::string::npos) break;
                        if (cp == 0 || std::isspace((unsigned char)lowTail[cp - 1])) { condPos = cp; break; }
                        search = cp + 1;
                    }
                }
                std::string modTail = condPos == std::string::npos ? tail : tail.substr(0, condPos);
                std::string lowMod = condPos == std::string::npos ? lowTail : lowTail.substr(0, condPos);
                std::string condTail = condPos == std::string::npos ? std::string() : tail.substr(condPos + 10);
                if (lowMod.find("xor(") != std::string::npos) p.skipMatch = true;
                if (lowMod.find("base64") != std::string::npos) p.skipMatch = true;
                bool hasWide = false, hasAscii = false, closeAfter = false;
                std::string afterClose;
                for (size_t k = 0; k < lowMod.size();) {
                    while (k < lowMod.size() && (std::isspace((unsigned char)lowMod[k]) || lowMod[k] == ';' || lowMod[k] == ',')) ++k;
                    if (k >= lowMod.size()) break;
                    if (lowMod[k] == '}') { closeAfter = true; afterClose = modTail.substr(k + 1); break; }
                    size_t e = k;
                    while (e < lowMod.size() && !std::isspace((unsigned char)lowMod[e]) && lowMod[e] != '}' && lowMod[e] != ',' && lowMod[e] != ';' && lowMod[e] != '(' && lowMod[e] != ')') ++e;
                    if (e == k) { ++k; continue; }
                    std::string tok = lowMod.substr(k, e - k);
                    k = e;
                    if (tok == "nocase") p.nocase = true;
                    else if (tok == "wide") hasWide = true;
                    else if (tok == "ascii") hasAscii = true;
                    else if (tok == "fullword") p.fullword = true;
                    else if (tok == "private") p.isPrivate = true;
                }
                p.wide = hasWide;
                p.ascii = hasAscii || !hasWide;
                if (p.isHex) {
                    p.nocase = false;
                    p.wide = false;
                    p.ascii = true;
                }
                if (p.isRegex) {
                    if (p.wide && !p.ascii) p.skipMatch = true;
                    if (!p.skipMatch && p.regexSource.empty()) p.skipMatch = true;
                    if (!p.skipMatch) {
                        if (IsRegexTooComplex(p.regexSource)) {
                            p.regexValid = false;
                        } else {
                            try {
                                std::regex_constants::syntax_option_type fl = std::regex_constants::ECMAScript;
                                if (p.nocase) fl |= std::regex_constants::icase;
                                p.re = std::make_shared<std::regex>(p.regexSource, fl);
                                p.regexValid = true;
                            } catch (const std::regex_error&) {
                                p.regexValid = false;
                                p.re.reset();
                            } catch (...) {
                                p.regexValid = false;
                                p.re.reset();
                            }
                        }
                    }
                }
                cur.patterns.push_back(std::move(p));
                if (condPos != std::string::npos) {
                    // Compact form: strings: ... condition: ... on the same line.
                    st = State::Condition;
                    std::string ctext = TrimAscii(condTail);
                    size_t close = FindOutsideQuote(ctext, '}');
                    std::string part = close == std::string::npos ? ctext : TrimAscii(ctext.substr(0, close));
                    if (!part.empty()) {
                        if (!cur.condition.empty()) cur.condition += L" ";
                        cur.condition += util::Widen(part);
                    }
                    if (close != std::string::npos) {
                        line = TrimAscii(ctext.substr(close + 1));
                        finalize();
                        continue;
                    }
                    break;
                }
                if (closeAfter) {
                    line = TrimAscii(afterClose);
                    finalize();
                    continue;
                }
                break;
            } else if (st == State::Condition) {
                size_t close = FindOutsideQuote(line, '}');
                std::string part = close == std::string::npos ? line : TrimAscii(line.substr(0, close));
                if (!part.empty()) {
                    if (!cur.condition.empty()) cur.condition += L" ";
                    cur.condition += util::Widen(part);
                }
                if (close != std::string::npos) {
                    line = TrimAscii(line.substr(close + 1));
                    finalize();
                    continue;
                }
                break;
            } else {
                // Idle inside a rule: tolerate a standalone opening brace or junk.
                break;
            }
        }
    }
    if (inRule) finalize();
    return any;
}

bool YaraEngine::MatchPattern(const Pattern& p, const std::vector<unsigned char>& data,
                              const std::vector<unsigned char>& lowerData, size_t& outPos) {
    size_t len = 0;
    return FindNextMatch(p, data, lowerData, 0, outPos, len);
}

bool YaraEngine::FindNextMatch(const Pattern& p, const std::vector<unsigned char>& data,
                               const std::vector<unsigned char>& lowerData, size_t from,
                               size_t& outPos, size_t& outLen) {
    outPos = 0;
    outLen = 0;
    if (p.skipMatch) return false;
    if (p.isHex) {
        const size_t hn = p.hex.size();
        if (hn == 0 || from > data.size() || data.size() - from < hn) return false;
        const size_t limit = data.size() - hn;
        for (size_t i = from; i <= limit; ++i) {
            bool ok = true;
            for (size_t j = 0; j < hn; ++j) {
                if (p.hex[j] < 0) continue;
                if (data[i + j] != (unsigned char)p.hex[j]) { ok = false; break; }
            }
            if (ok) { outPos = i; outLen = hn; return true; }
        }
        return false;
    }
    if (p.isRegex) {
        if (!p.regexValid || !p.re) return false;
        if (p.wide && !p.ascii) return false; // UTF-16 regex matching is not supported
        static const char kEmptyByte = 0;
        const char* base = data.empty() ? &kEmptyByte : reinterpret_cast<const char*>(data.data());
        const size_t n = data.size();
        if (from > n) return false;
        const char* endPtr = base + n;
        size_t searchStart = from;
        int attempts = 0;
        while (searchStart <= n && attempts < 4096) {
            const char* first = base + searchStart;
            std::match_results<const char*> m;
            bool found = false;
            try {
                found = std::regex_search(first, endPtr, m, *p.re, std::regex_constants::match_default);
            } catch (...) {
                return false;
            }
            if (!found) return false;
            size_t pos = searchStart + (size_t)m.position();
            size_t len = (size_t)m.length();
            bool ok = true;
            if (p.fullword) {
                if (pos > 0 && IsWordChar(data[pos - 1])) ok = false;
                if (ok && pos + len < n && IsWordChar(data[pos + len])) ok = false;
            }
            if (ok) { outPos = pos; outLen = len; return true; }
            if (pos >= n) return false;
            searchStart = pos + 1;
            ++attempts;
        }
        return false;
    }
    if (p.bytes.empty()) return false;
    auto findMode = [&](bool wideMode, size_t& foundPos, size_t& foundLen) -> bool {
        std::vector<unsigned char> needle;
        if (wideMode) {
            needle.reserve(p.bytes.size() * 2);
            for (unsigned char b : p.bytes) { needle.push_back(b); needle.push_back(0); }
        } else {
            needle = p.bytes;
        }
        if (p.nocase) for (auto& b : needle) b = (unsigned char)std::tolower(b);
        const std::vector<unsigned char>& src = p.nocase ? lowerData : data;
        const size_t nn = needle.size();
        if (nn == 0 || from > src.size() || src.size() < nn || from > src.size() - nn) return false;
        const unsigned char* base = src.data();
        const size_t limit = src.size() - nn + 1;
        size_t pos = from;
        while (pos < limit) {
            const void* found = memchr(base + pos, needle[0], limit - pos);
            if (!found) break;
            size_t idx = (size_t)((const unsigned char*)found - base);
            if (memcmp(base + idx, needle.data(), nn) == 0) {
                bool ok = true;
                if (p.fullword) {
                    if (idx > 0 && IsWordChar(data[idx - 1])) ok = false;
                    if (ok && idx + nn < data.size() && IsWordChar(data[idx + nn])) ok = false;
                }
                if (ok) { foundPos = idx; foundLen = nn; return true; }
            }
            pos = idx + 1;
        }
        return false;
    };
    bool found = false;
    size_t bestPos = 0, bestLen = 0;
    if (p.ascii) {
        size_t fp = 0, fl = 0;
        if (findMode(false, fp, fl)) { found = true; bestPos = fp; bestLen = fl; }
    }
    if (p.wide) {
        size_t fp = 0, fl = 0;
        if (findMode(true, fp, fl) && (!found || fp < bestPos)) { found = true; bestPos = fp; bestLen = fl; }
    }
    if (found) { outPos = bestPos; outLen = bestLen; }
    return found;
}

namespace {

enum class TokType {
    End, LParen, RParen, Comma, DollarId, HashId, Number, Word, Op,
    DotDot, Plus, Minus, Star, Backslash, Percent
};

struct Tok {
    TokType type = TokType::End;
    std::wstring text;
    std::wstring lower;
    int64_t num = 0;
};

} // namespace

struct YaraEngine::CondParser {
    const YaraEngine& eng;
    const Rule& rule;
    const std::vector<unsigned char>& data;
    const std::vector<unsigned char>& lowerData;
    const std::vector<bool>& hits;

    std::vector<Tok> toks;
    size_t ti = 0;
    int depth = 0;
    static constexpr uint64_t kCountCap = 1000000;

    struct CountCache {
        bool computed = false;
        uint64_t count = 0;
        bool exact = false;
    };
    std::vector<CountCache> counts;

    struct Val {
        enum Kind { Bool, Int, Undef } kind = Bool;
        bool b = false;
        int64_t i = 0;
        static Val FromBool(bool v) { Val x; x.kind = Bool; x.b = v; return x; }
        static Val FromInt(int64_t v) { Val x; x.kind = Int; x.i = v; return x; }
        static Val Undefined() { Val x; x.kind = Undef; return x; }
    };

    CondParser(const YaraEngine& e, const Rule& r, const std::vector<unsigned char>& d,
               const std::vector<unsigned char>& ld, const std::vector<bool>& h)
        : eng(e), rule(r), data(d), lowerData(ld), hits(h) {}

    void Tokenize() {
        toks.clear();
        const std::wstring& s = rule.condition;
        const size_t n = s.size();
        size_t p = 0;
        auto pushTok = [&](TokType tt, const std::wstring& text, const std::wstring& lower, int64_t num) {
            Tok t;
            t.type = tt;
            t.text = text;
            t.lower = lower;
            t.num = num;
            toks.push_back(std::move(t));
        };
        while (p < n && toks.size() < 8192) {
            wchar_t c = s[p];
            if (IsSpaceW(c)) { ++p; continue; }
            if (c == L'(') { pushTok(TokType::LParen, L"(", L"", 0); ++p; continue; }
            if (c == L')') { pushTok(TokType::RParen, L")", L"", 0); ++p; continue; }
            if (c == L',') { pushTok(TokType::Comma, L",", L"", 0); ++p; continue; }
            if (c == L'+') { pushTok(TokType::Plus, L"+", L"", 0); ++p; continue; }
            if (c == L'-') { pushTok(TokType::Minus, L"-", L"", 0); ++p; continue; }
            if (c == L'*') { pushTok(TokType::Star, L"*", L"", 0); ++p; continue; }
            if (c == L'\\') { pushTok(TokType::Backslash, L"\\", L"", 0); ++p; continue; }
            if (c == L'%') { pushTok(TokType::Percent, L"%", L"", 0); ++p; continue; }
            if (c == L'$' || c == L'#') {
                size_t st = p++;
                while (p < n && IsAsciiAlnumW(s[p])) ++p;
                if (p < n && s[p] == L'*') ++p;
                std::wstring text = s.substr(st, p - st);
                pushTok(c == L'$' ? TokType::DollarId : TokType::HashId, text, text, 0);
                continue;
            }
            if (IsAsciiDigitW(c)) {
                uint64_t val = 0;
                const uint64_t kMax = (uint64_t)std::numeric_limits<int64_t>::max();
                if (c == L'0' && p + 1 < n && (s[p + 1] == L'x' || s[p + 1] == L'X')) {
                    p += 2;
                    while (p < n) {
                        wchar_t h = s[p];
                        int d = -1;
                        if (h >= L'0' && h <= L'9') d = (int)(h - L'0');
                        else if (h >= L'a' && h <= L'f') d = (int)(h - L'a' + 10);
                        else if (h >= L'A' && h <= L'F') d = (int)(h - L'A' + 10);
                        if (d < 0) break;
                        if (val > (kMax >> 4)) val = kMax;
                        else val = val * 16 + (uint64_t)d;
                        ++p;
                    }
                } else {
                    while (p < n && IsAsciiDigitW(s[p])) {
                        int d = (int)(s[p] - L'0');
                        if (val > (kMax - (uint64_t)d) / 10) val = kMax;
                        else val = val * 10 + (uint64_t)d;
                        ++p;
                    }
                }
                if (p < n && IsAsciiAlphaW(s[p])) {
                    size_t st = p;
                    while (p < n && IsAsciiAlnumW(s[p])) ++p;
                    std::string suf;
                    for (size_t k = st; k < p; ++k) suf.push_back((char)LowerW(s[k]));
                    uint64_t mult = 1;
                    if (suf == "kb") mult = 1024ULL;
                    else if (suf == "mb") mult = 1024ULL * 1024ULL;
                    else if (suf == "gb") mult = 1024ULL * 1024ULL * 1024ULL;
                    if (mult > 1) {
                        if (val > kMax / mult) val = kMax;
                        else val *= mult;
                    }
                }
                int64_t num = (int64_t)(val > kMax ? kMax : val);
                pushTok(TokType::Number, std::to_wstring(num), L"", num);
                continue;
            }
            if (IsAsciiAlphaW(c) || c == L'_') {
                size_t st = p;
                while (p < n && IsAsciiAlnumW(s[p])) ++p;
                std::wstring text = s.substr(st, p - st);
                std::wstring low;
                low.reserve(text.size());
                for (wchar_t ch : text) low.push_back(LowerW(ch));
                pushTok(TokType::Word, text, low, 0);
                continue;
            }
            if (c == L'.' && p + 1 < n && s[p + 1] == L'.') { pushTok(TokType::DotDot, L"..", L"", 0); p += 2; continue; }
            if (c == L'=' && p + 1 < n && s[p + 1] == L'=') { pushTok(TokType::Op, L"==", L"", 0); p += 2; continue; }
            if (c == L'!' && p + 1 < n && s[p + 1] == L'=') { pushTok(TokType::Op, L"!=", L"", 0); p += 2; continue; }
            if (c == L'<' && p + 1 < n && s[p + 1] == L'=') { pushTok(TokType::Op, L"<=", L"", 0); p += 2; continue; }
            if (c == L'>' && p + 1 < n && s[p + 1] == L'=') { pushTok(TokType::Op, L">=", L"", 0); p += 2; continue; }
            if (c == L'<') { pushTok(TokType::Op, L"<", L"", 0); ++p; continue; }
            if (c == L'>') { pushTok(TokType::Op, L">", L"", 0); ++p; continue; }
            if (c == L'=') { pushTok(TokType::Op, L"=", L"", 0); ++p; continue; }
            ++p; // skip unknown character
        }
        pushTok(TokType::End, L"", L"", 0);
    }

    const Tok& Peek(size_t off) const {
        size_t i = ti + off;
        if (i >= toks.size()) return toks.back();
        return toks[i];
    }
    const Tok& Cur() const { return Peek(0); }
    void Advance() { if (ti + 1 < toks.size()) ++ti; }
    bool Accept(TokType tt) { if (Cur().type == tt) { Advance(); return true; } return false; }
    bool IsWord(const wchar_t* w) const { return Cur().type == TokType::Word && Cur().lower == w; }
    bool PeekWord(size_t off, const wchar_t* w) const {
        const Tok& t = Peek(off);
        return t.type == TokType::Word && t.lower == w;
    }
    bool AcceptWord(const wchar_t* w) { if (IsWord(w)) { Advance(); return true; } return false; }

    static bool Truthy(const Val& v) {
        if (v.kind == Val::Bool) return v.b;
        if (v.kind == Val::Int) return v.i != 0;
        return false;
    }

    static bool ApplyCmp(int64_t a, const std::wstring& op, int64_t b) {
        if (op == L"==" || op == L"=") return a == b;
        if (op == L"!=") return a != b;
        if (op == L"<") return a < b;
        if (op == L"<=") return a <= b;
        if (op == L">") return a > b;
        if (op == L">=") return a >= b;
        return false;
    }

    void SelectIndices(const Tok& idTok, std::vector<size_t>& out) const {
        out.clear();
        if (idTok.text.empty()) return;
        // '#a' (occurrence count) and '$a' (presence) both refer to string $a.
        std::wstring t = idTok.text;
        if (t[0] == L'#') t[0] = L'$';
        if (t.back() == L'*') {
            std::wstring prefix = t.substr(0, t.size() - 1);
            for (size_t i = 0; i < rule.patterns.size(); ++i) {
                const std::wstring& id = rule.patterns[i].id;
                if (id.size() >= prefix.size() && id.compare(0, prefix.size(), prefix) == 0) out.push_back(i);
            }
        } else {
            for (size_t i = 0; i < rule.patterns.size(); ++i) {
                if (rule.patterns[i].id == t) { out.push_back(i); break; }
            }
        }
    }

    void SelectInto(const Tok& idTok, std::vector<bool>& sel) const {
        const std::wstring& t = idTok.text;
        if (t.empty()) return;
        if (t.back() == L'*') {
            std::wstring prefix = t.substr(0, t.size() - 1);
            for (size_t i = 0; i < rule.patterns.size(); ++i) {
                const std::wstring& id = rule.patterns[i].id;
                if (id.size() >= prefix.size() && id.compare(0, prefix.size(), prefix) == 0) sel[i] = true;
            }
        } else {
            for (size_t i = 0; i < rule.patterns.size(); ++i) {
                if (rule.patterns[i].id == t) { sel[i] = true; break; }
            }
        }
    }

    bool AnyHit(const Tok& idTok) const {
        std::vector<size_t> idx;
        SelectIndices(idTok, idx);
        for (size_t i : idx) if (hits[i]) return true;
        return false;
    }

    bool MatchAt(const Tok& idTok, uint64_t off) const {
        if (off > data.size()) return false;
        std::vector<size_t> idx;
        SelectIndices(idTok, idx);
        for (size_t i : idx) {
            size_t pos = 0, len = 0;
            if (FindNextMatch(rule.patterns[i], data, lowerData, (size_t)off, pos, len) && pos == (size_t)off) return true;
        }
        return false;
    }

    bool MatchInRange(const Tok& idTok, int64_t loIn, int64_t hiIn) const {
        if (hiIn < 0 || hiIn < loIn) return false;
        uint64_t lo = loIn < 0 ? 0 : (uint64_t)loIn;
        uint64_t hi = (uint64_t)hiIn;
        if (lo > (uint64_t)data.size()) return false;
        if (hi > (uint64_t)data.size()) hi = (uint64_t)data.size();
        std::vector<size_t> idx;
        SelectIndices(idTok, idx);
        for (size_t i : idx) {
            const Pattern& p = rule.patterns[i];
            size_t searchFrom = (size_t)lo;
            int guard = 0;
            while (searchFrom <= data.size() && guard < 8192) {
                size_t pos = 0, len = 0;
                if (!FindNextMatch(p, data, lowerData, searchFrom, pos, len)) break;
                if ((uint64_t)pos > hi) break;
                uint64_t endExclusive = (uint64_t)pos + (uint64_t)len;
                if ((uint64_t)pos >= lo && endExclusive <= hi + 1) return true;
                if ((uint64_t)pos >= hi) break;
                searchFrom = pos + 1;
                ++guard;
            }
        }
        return false;
    }

    uint64_t GetCountUpTo(size_t idx, uint64_t limit, bool& exact) {
        if (idx >= counts.size()) { exact = true; return 0; }
        uint64_t scanLimit = std::min<uint64_t>(limit, kCountCap);
        CountCache& c = counts[idx];
        if (c.computed && (c.exact || c.count >= scanLimit)) {
            exact = c.exact || (c.count < scanLimit);
            return c.count;
        }
        const Pattern& p = rule.patterns[idx];
        uint64_t cnt = 0;
        bool naturalEnd = false;
        size_t from = 0;
        while (cnt < scanLimit) {
            size_t pos = 0, len = 0;
            if (!FindNextMatch(p, data, lowerData, from, pos, len)) { naturalEnd = true; break; }
            ++cnt;
            if (pos >= data.size()) from = data.size() + 1;
            else from = pos + 1;
        }
        bool isExact = naturalEnd || (cnt >= scanLimit && scanLimit >= kCountCap);
        c.computed = true;
        c.count = cnt;
        c.exact = isExact;
        exact = isExact;
        return cnt;
    }

    // Returns true only when the sum is fully known; otherwise out is the
    // lower bound reached at 'limit'.
    bool SumCountUpTo(const Tok& idTok, uint64_t limit, uint64_t& out) {
        std::vector<size_t> idx;
        SelectIndices(idTok, idx);
        uint64_t sum = 0;
        bool allExact = true;
        for (size_t i : idx) {
            uint64_t need = limit > sum ? limit - sum : 0;
            if (need == 0) { out = sum; return false; }
            bool ex = true;
            uint64_t c = GetCountUpTo(i, need, ex);
            sum += c;
            if (!ex) allExact = false;
            if (sum >= limit) { out = sum; return allExact; }
        }
        out = sum;
        return allExact;
    }

    uint64_t CountFull(const Tok& idTok) {
        uint64_t c = 0;
        SumCountUpTo(idTok, kCountCap, c);
        return c;
    }

    Val CompareHashCount(const Tok& idTok, const std::wstring& op, const Val& rhs) {
        if (rhs.kind != Val::Int) return Val::FromBool(false);
        int64_t N = rhs.i;
        bool knownOp = (op == L">" || op == L">=" || op == L"<" || op == L"<=" || op == L"==" || op == L"=" || op == L"!=");
        if (!knownOp) return Val::FromBool(false);
        if (N < 0) {
            if (op == L">" || op == L">=" || op == L"!=") return Val::FromBool(true);
            return Val::FromBool(false);
        }
        uint64_t n = (uint64_t)N;
        if (op == L">=" && n == 0) return Val::FromBool(true);
        uint64_t limit = 1;
        if (op == L">" || op == L"==" || op == L"=" || op == L"!=" || op == L"<=") limit = n + 1;
        else if (op == L">=") limit = n;
        else if (op == L"<") limit = (n == 0) ? 1 : n;
        uint64_t c = 0;
        bool exact = SumCountUpTo(idTok, limit, c);
        if (exact) return Val::FromBool(ApplyCmp((int64_t)c, op, N));
        if (op == L">" || op == L">=" || op == L"!=") return Val::FromBool(true);
        return Val::FromBool(false);
    }

    Val ParseStringLoc() {
        Tok idTok = Cur();
        Advance();
        if (AcceptWord(L"at")) {
            Val off = ParseAdditive();
            if (off.kind != Val::Int || off.i < 0) return Val::FromBool(false);
            return Val::FromBool(MatchAt(idTok, (uint64_t)off.i));
        }
        if (AcceptWord(L"in")) {
            if (!Accept(TokType::LParen)) return Val::FromBool(false);
            Val lo = ParseAdditive();
            if (!Accept(TokType::DotDot)) {
                int guard = 0;
                while (Cur().type != TokType::End && Cur().type != TokType::RParen && ++guard < 256) Advance();
                Accept(TokType::RParen);
                return Val::FromBool(false);
            }
            Val hi = ParseAdditive();
            Accept(TokType::RParen);
            if (lo.kind != Val::Int || hi.kind != Val::Int) return Val::FromBool(false);
            return Val::FromBool(MatchInRange(idTok, lo.i, hi.i));
        }
        return Val::FromBool(AnyHit(idTok));
    }

    bool IsOfStart() const {
        const Tok& a = Cur();
        const Tok& b = Peek(1);
        if (b.type != TokType::Word || b.lower != L"of") return false;
        if (a.type == TokType::Number) return true;
        if (a.type == TokType::Word && (a.lower == L"any" || a.lower == L"all" || a.lower == L"none")) return true;
        return false;
    }

    Val ParseOf() {
        Tok q = Cur();
        Advance();
        if (IsWord(L"of")) Advance();
        std::vector<bool> sel(rule.patterns.size(), false);
        if (IsWord(L"them")) {
            Advance();
            for (size_t i = 0; i < sel.size(); ++i) sel[i] = true;
        } else if (Cur().type == TokType::LParen) {
            Advance();
            int guard = 0;
            while (Cur().type != TokType::End && Cur().type != TokType::RParen && ++guard < 4096) {
                if (Cur().type == TokType::DollarId) {
                    SelectInto(Cur(), sel);
                    Advance();
                } else {
                    Advance();
                }
                if (Cur().type == TokType::Comma) Advance();
            }
            Accept(TokType::RParen);
        } else {
            return Val::FromBool(false);
        }
        size_t selected = 0, hitCount = 0;
        for (size_t i = 0; i < sel.size(); ++i) {
            if (sel[i]) {
                ++selected;
                if (hits[i]) ++hitCount;
            }
        }
        if (q.type == TokType::Number) {
            if (q.num <= 0) return Val::FromBool(true);
            return Val::FromBool((uint64_t)q.num <= (uint64_t)hitCount);
        }
        if (q.lower == L"any") return Val::FromBool(selected > 0 && hitCount > 0);
        if (q.lower == L"all") return Val::FromBool(selected > 0 && hitCount == selected);
        if (q.lower == L"none") return Val::FromBool(hitCount == 0);
        return Val::FromBool(false);
    }

    Val Arith(const Val& a, const Val& b, wchar_t op) const {
        if (a.kind != Val::Int || b.kind != Val::Int) return Val::Undefined();
        uint64_t ua = (uint64_t)a.i, ub = (uint64_t)b.i;
        switch (op) {
        case L'+': return Val::FromInt((int64_t)(ua + ub));
        case L'-': return Val::FromInt((int64_t)(ua - ub));
        case L'*': return Val::FromInt((int64_t)(ua * ub));
        case L'\\':
        case L'/':
            if (b.i == 0) return Val::Undefined();
            if (a.i == std::numeric_limits<int64_t>::min() && b.i == -1) return Val::Undefined();
            return Val::FromInt(a.i / b.i);
        case L'%':
            if (b.i == 0) return Val::Undefined();
            if (a.i == std::numeric_limits<int64_t>::min() && b.i == -1) return Val::Undefined();
            return Val::FromInt(a.i % b.i);
        default: return Val::Undefined();
        }
    }

    Val ParseMultiplicative() {
        Val v = ParseUnary();
        int guard = 0;
        while (guard++ < 256) {
            wchar_t op = 0;
            if (Cur().type == TokType::Star) op = L'*';
            else if (Cur().type == TokType::Backslash) op = L'\\';
            else if (Cur().type == TokType::Percent) op = L'%';
            else break;
            Advance();
            Val r = ParseUnary();
            v = Arith(v, r, op);
        }
        return v;
    }

    Val ParseAdditive() {
        Val v = ParseMultiplicative();
        int guard = 0;
        while (guard++ < 256) {
            wchar_t op = 0;
            if (Cur().type == TokType::Plus) op = L'+';
            else if (Cur().type == TokType::Minus) op = L'-';
            else break;
            Advance();
            Val r = ParseMultiplicative();
            v = Arith(v, r, op);
        }
        return v;
    }

    Val ParseUnary() {
        if (Cur().type == TokType::Minus) {
            Advance();
            Val v = ParseUnary();
            if (v.kind != Val::Int) return Val::Undefined();
            return Val::FromInt((int64_t)(0ULL - (uint64_t)v.i));
        }
        if (Cur().type == TokType::Plus) {
            Advance();
            return ParseUnary();
        }
        return ParsePrimary();
    }

    Val ParsePrimaryInner() {
        Tok t = Cur();
        if (t.type == TokType::LParen) {
            Advance();
            Val v = ParseOr();
            Accept(TokType::RParen);
            return v;
        }
        if (t.type == TokType::Number) { Advance(); return Val::FromInt(t.num); }
        if (t.type == TokType::DollarId) { Advance(); return Val::FromBool(AnyHit(t)); }
        if (t.type == TokType::HashId) { Advance(); return Val::FromInt((int64_t)CountFull(t)); }
        if (t.type == TokType::Word) {
            const std::wstring w = t.lower;
            if (w == L"true") { Advance(); return Val::FromBool(true); }
            if (w == L"false") { Advance(); return Val::FromBool(false); }
            if (w == L"filesize") { Advance(); return Val::FromInt((int64_t)data.size()); }
            int width = 0;
            bool be = false, sign = false;
            if (w == L"uint8") { width = 1; }
            else if (w == L"uint16") { width = 2; }
            else if (w == L"uint32") { width = 4; }
            else if (w == L"uint16be") { width = 2; be = true; }
            else if (w == L"uint32be") { width = 4; be = true; }
            else if (w == L"int8") { width = 1; sign = true; }
            else if (w == L"int16") { width = 2; sign = true; }
            else if (w == L"int32") { width = 4; sign = true; }
            if (width > 0) {
                Advance();
                if (!Accept(TokType::LParen)) return Val::Undefined();
                Val offv = ParseAdditive();
                Accept(TokType::RParen);
                if (offv.kind != Val::Int || offv.i < 0) return Val::Undefined();
                uint64_t off = (uint64_t)offv.i;
                if (off + (uint64_t)width > (uint64_t)data.size()) return Val::Undefined();
                uint64_t v = 0;
                if (be) {
                    for (int k = 0; k < width; ++k) v = (v << 8) | (uint64_t)data[(size_t)off + (size_t)k];
                } else {
                    for (int k = width - 1; k >= 0; --k) v = (v << 8) | (uint64_t)data[(size_t)off + (size_t)k];
                }
                if (sign) {
                    uint64_t signBit = 1ULL << (width * 8 - 1);
                    if (v & signBit) {
                        uint64_t mask = ~((1ULL << (width * 8)) - 1ULL);
                        v |= mask;
                    }
                }
                return Val::FromInt((int64_t)v);
            }
            Advance();
            if (Cur().type == TokType::LParen) {
                int d = 0;
                int guard = 0;
                do {
                    if (Cur().type == TokType::LParen) ++d;
                    else if (Cur().type == TokType::RParen) --d;
                    Advance();
                    ++guard;
                } while (d > 0 && Cur().type != TokType::End && guard < 1024);
            }
            return Val::FromBool(false);
        }
        if (t.type != TokType::End) Advance();
        return Val::FromBool(false);
    }

    Val ParsePrimary() {
        if (++depth > 96) { --depth; return Val::FromBool(false); }
        Val v = ParsePrimaryInner();
        --depth;
        return v;
    }

    Val ParseNot() {
        if (IsWord(L"not")) {
            Advance();
            if (++depth > 96) { --depth; return Val::FromBool(false); }
            Val v = ParseNot();
            --depth;
            return Val::FromBool(!Truthy(v));
        }
        return ParseComparison();
    }

    Val ParseComparison() {
        if (IsOfStart()) return ParseOf();
        if (Cur().type == TokType::DollarId && (PeekWord(1, L"at") || PeekWord(1, L"in"))) {
            return ParseStringLoc();
        }
        if (Cur().type == TokType::HashId && Peek(1).type == TokType::Op) {
            Tok idTok = Cur();
            std::wstring op = Peek(1).text;
            Advance();
            Advance();
            Val rhs = ParseAdditive();
            return CompareHashCount(idTok, op, rhs);
        }
        Val lhs = ParseAdditive();
        if (Cur().type == TokType::Op) {
            std::wstring op = Cur().text;
            Advance();
            Val rhs = ParseAdditive();
            if (lhs.kind == Val::Undef || rhs.kind == Val::Undef) return Val::FromBool(false);
            int64_t a = lhs.kind == Val::Bool ? (lhs.b ? 1 : 0) : lhs.i;
            int64_t b = rhs.kind == Val::Bool ? (rhs.b ? 1 : 0) : rhs.i;
            return Val::FromBool(ApplyCmp(a, op, b));
        }
        return lhs;
    }

    Val ParseAnd() {
        Val v = ParseNot();
        int guard = 0;
        while (guard++ < 1024 && IsWord(L"and")) {
            Advance();
            Val r = ParseNot();
            v = Val::FromBool(Truthy(v) && Truthy(r));
        }
        return v;
    }

    Val ParseOr() {
        Val v = ParseAnd();
        int guard = 0;
        while (guard++ < 1024 && IsWord(L"or")) {
            Advance();
            Val r = ParseAnd();
            v = Val::FromBool(Truthy(v) || Truthy(r));
        }
        return v;
    }

    bool Evaluate() {
        Tokenize();
        counts.assign(rule.patterns.size(), CountCache{});
        if (toks.size() <= 1) return false;
        Val v = ParseOr();
        return Truthy(v);
    }
};

bool YaraEngine::Evaluate(const Rule& rule, const std::vector<unsigned char>& data,
                          const std::vector<unsigned char>& lowerData, std::wstring& outMatched) const {
    std::vector<bool> hits(rule.patterns.size(), false);
    std::wstring firstMatched;
    for (size_t i = 0; i < rule.patterns.size(); ++i) {
        size_t pos = 0;
        if (MatchPattern(rule.patterns[i], data, lowerData, pos)) {
            hits[i] = true;
            if (firstMatched.empty()) firstMatched = rule.patterns[i].id;
        }
    }
    CondParser parser(*this, rule, data, lowerData, hits);
    bool matched = parser.Evaluate();
    if (matched && !firstMatched.empty()) outMatched = firstMatched;
    return matched;
}

std::vector<YaraMatch> YaraEngine::ScanBytes(const std::vector<unsigned char>& data, const std::wstring& path) const {
    std::vector<YaraMatch> out;
    bool needLower = false;
    for (const auto& r : rules_) {
        for (const auto& p : r.patterns) {
            if (p.nocase && !p.isRegex && !p.isHex && !p.skipMatch && !p.bytes.empty()) { needLower = true; break; }
        }
        if (needLower) break;
    }
    std::vector<unsigned char> lowerData;
    if (needLower) {
        lowerData.resize(data.size());
        for (size_t i = 0; i < data.size(); ++i) lowerData[i] = (unsigned char)std::tolower(data[i]);
    }
    for (const auto& r : rules_) {
        std::wstring matched;
        if (!Evaluate(r, data, lowerData, matched)) continue;
        YaraMatch m;
        m.rule = r.name;
        m.severity = r.severity;
        m.category = r.category;
        m.game = r.game;
        m.description = r.description;
        m.matchedString = matched;
        m.filePath = path;
        out.push_back(std::move(m));
    }
    return out;
}

std::vector<YaraMatch> YaraEngine::ScanFile(const std::wstring& path) const {
    std::vector<unsigned char> data;
    if (!ReadFileBytes(path, data, 12u * 1024u * 1024u)) return {};
    return ScanBytes(data, path);
}
