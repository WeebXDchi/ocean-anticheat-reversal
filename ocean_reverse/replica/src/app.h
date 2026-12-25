#pragma once
#include "db.h"
#include <windows.h>
#include <atomic>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#define APP_WM_SCAN_DONE (WM_APP + 1)
#define APP_WM_REFRESH   (WM_APP + 2)

struct Theme {
    COLORREF bg = RGB(31, 42, 68);
    COLORREF panel = RGB(24, 34, 56);
    COLORREF panel2 = RGB(21, 30, 50);
    COLORREF accent = RGB(59, 130, 246);
    COLORREF accent2 = RGB(96, 165, 250);
    COLORREF text = RGB(230, 240, 255);
    COLORREF muted = RGB(153, 187, 238);
    COLORREF soft = RGB(147, 197, 253);
    COLORREF border = RGB(46, 66, 104);
    COLORREF danger = RGB(248, 113, 113);
    COLORREF warn = RGB(251, 191, 36);
    COLORREF good = RGB(52, 211, 153);
    std::wstring font = L"Segoe UI";
    bool displaytext = true;
};

void AppInitialize();
void AppShutdown();
Theme AppTheme();
std::string AppThemeJsonUtf8();
bool AppConsent();
void AppSetConsent(bool v);
std::vector<std::wstring> AppSelectedGames();
void AppSetSelectedGames(const std::vector<std::wstring>& games);
bool AppStartScanAsync(const std::vector<std::wstring>& games);
bool AppRunScanSync(const std::vector<std::wstring>& games, int& outCount, long long& outScanId);
bool AppIsScanning();
int AppProgress();
int AppScanElapsedSeconds();
std::wstring AppStatusText();
void AppSetStatus(int progress, const std::wstring& text);
Db& AppDb();
std::wstring AppServerUrl();
void AppSetServerUrl(const std::wstring& url);
HWND AppMainHwnd();
void AppSetMainHwnd(HWND hwnd);
