#pragma once
#include <string>
#include <vector>
#include <functional>

struct LuaFlag {
    std::wstring name;
    std::wstring category = L"Lua";
    std::wstring severity = L"Medium";
    std::wstring game = L"All Games";
    std::wstring path;
    std::wstring process;
    std::wstring sha256;
    std::wstring details;
};

struct LuaActivity {
    std::wstring category = L"Lua";
    std::wstring name;
    std::wstring detail;
    std::wstring severity = L"Info";
};

int RunLuaScripts(const std::wstring& scriptDir,
                  const std::function<void(const LuaFlag&)>& onFlag,
                  const std::function<void(const LuaActivity&)>& onActivity,
                  int* outScripts = nullptr,
                  int* outFlags = nullptr);
