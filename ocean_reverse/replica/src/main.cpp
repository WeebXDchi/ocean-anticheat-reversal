#include <windows.h>
#include <windowsx.h>
#include <shellapi.h>
#include "app.h"
#include "util.h"
#include "scanner.h"
#include "server.h"
#include <algorithm>
#include <cwctype>
#include <set>
#include <string>
#include <vector>

namespace {

constexpr int ID_TIMER = 1;
enum HitAction { ACT_NONE = 0, ACT_ACCEPT, ACT_DECLINE, ACT_GAME, ACT_ALL_GAMES, ACT_SCAN, ACT_DASHBOARD, ACT_DATA_FOLDER };

struct HitRegion { RECT r; int action; int index; };
struct Star { int x, y, r, shade; };

std::vector<HitRegion> gHits;
std::set<std::wstring> gSelectedGames;
DbStats gUiStats;
std::vector<Finding> gUiRecent;
std::vector<Star> gStars;
int gDpi = 96;
HFONT gFontTitle = nullptr, gFontSub = nullptr, gFontNormal = nullptr, gFontBold = nullptr;
HFONT gFontSmall = nullptr, gFontTiny = nullptr, gFontMono = nullptr;
int gLastProgress = -1;
bool gShowConsent = true;

int S(int v) { return MulDiv(v, gDpi, 96); }

COLORREF Blend(COLORREF a, COLORREF b, int pctA, int pctB) {
    int den = pctA + pctB;
    if (den <= 0) return a;
    auto c = [&](int x, int y) { return (BYTE)((x * pctA + y * pctB) / den); };
    return RGB(c(GetRValue(a), GetRValue(b)), c(GetGValue(a), GetGValue(b)), c(GetBValue(a), GetBValue(b)));
}

struct Palette {
    COLORREF bg, card, card2, border, text, muted, dim, accent, accent2, white;
};

Palette MakePalette(const Theme& t) {
    Palette p{};
    p.bg = Blend(t.bg, RGB(4, 6, 11), 14, 86);
    p.card = Blend(p.bg, RGB(255, 255, 255), 93, 7);
    p.card2 = Blend(p.bg, RGB(255, 255, 255), 96, 4);
    p.border = Blend(p.bg, RGB(255, 255, 255), 82, 18);
    p.text = RGB(238, 242, 250);
    p.muted = RGB(138, 148, 168);
    p.dim = RGB(92, 102, 122);
    p.accent = t.accent;
    p.accent2 = t.accent2;
    p.white = RGB(255, 255, 255);
    return p;
}

HFONT MakeFont(int px, int weight, const wchar_t* face) {
    return CreateFontW(-S(px), 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                       OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                       DEFAULT_PITCH | FF_DONTCARE, face);
}

void DestroyFonts() {
    for (HFONT* f : { &gFontTitle, &gFontSub, &gFontNormal, &gFontBold, &gFontSmall, &gFontTiny, &gFontMono }) {
        if (*f) { DeleteObject(*f); *f = nullptr; }
    }
}

void CreateFonts() {
    Theme t = AppTheme();
    const wchar_t* face = t.font.empty() ? L"Segoe UI" : t.font.c_str();
    gFontTitle = MakeFont(21, FW_SEMIBOLD, face);
    gFontSub = MakeFont(10, FW_BOLD, face);
    gFontNormal = MakeFont(14, FW_NORMAL, face);
    gFontBold = MakeFont(13, FW_SEMIBOLD, face);
    gFontSmall = MakeFont(11, FW_NORMAL, face);
    gFontTiny = MakeFont(10, FW_NORMAL, face);
    gFontMono = MakeFont(42, FW_BOLD, L"Consolas");
}

void InitStars() {
    if (!gStars.empty()) return;
    unsigned int seed = 0x4F434541u;
    auto rnd = [&]() { seed = seed * 1664525u + 1013904223u; return seed; };
    for (int i = 0; i < 150; ++i) {
        Star s{};
        s.x = (int)(rnd() % 960);
        s.y = (int)(rnd() % 680);
        int z = (int)(rnd() % 10);
        s.r = (z < 6) ? 1 : (z < 9 ? 2 : 3);
        s.shade = 70 + (int)(rnd() % 110);
        gStars.push_back(s);
    }
}

void FillSolid(HDC dc, const RECT& r, COLORREF c) {
    HBRUSH b = CreateSolidBrush(c);
    FillRect(dc, &r, b);
    DeleteObject(b);
}

void RoundRectC(HDC dc, const RECT& r, int rad, COLORREF fill, COLORREF border, int borderPx = 1) {
    HBRUSH br = CreateSolidBrush(fill);
    HPEN pen = CreatePen(PS_SOLID, borderPx, border);
    HGDIOBJ ob = SelectObject(dc, br), op = SelectObject(dc, pen);
    RoundRect(dc, r.left, r.top, r.right, r.bottom, rad, rad);
    SelectObject(dc, ob); SelectObject(dc, op);
    DeleteObject(br); DeleteObject(pen);
}

void DrawTextBlock(HDC dc, const std::wstring& text, RECT r, COLORREF color, HFONT font, UINT flags) {
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, color);
    HGDIOBJ old = SelectObject(dc, font);
    DrawTextW(dc, text.c_str(), (int)text.size(), &r, flags);
    SelectObject(dc, old);
}

void AddHit(RECT r, int action, int index = 0) { gHits.push_back({ r, action, index }); }

void DrawButton(HDC dc, const Palette& p, const RECT& r, const std::wstring& label, int style) {
    // style: 0 dark outline, 1 primary accent, 2 selected chip
    COLORREF fill = p.card, border = p.border, text = p.text;
    if (style == 1) { fill = p.accent; border = p.accent2; text = RGB(255, 255, 255); }
    else if (style == 2) { fill = Blend(p.accent, p.bg, 30, 70); border = p.accent; text = p.white; }
    RoundRectC(dc, r, S(6), fill, border);
    DrawTextBlock(dc, label, r, text, style == 1 ? gFontBold : gFontSmall,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
}

void RefreshUiData() {
    AppDb().GetStats(gUiStats);
    AppDb().GetRecent(6, gUiRecent);
}

void DrawBackground(HDC dc, int w, int h, const Palette& p) {
    FillSolid(dc, RECT{ 0, 0, w, h }, p.bg);
    InitStars();
    for (const auto& s : gStars) {
        int x = S(s.x), y = S(s.y), r = S(s.r);
        COLORREF c = RGB(s.shade, s.shade, std::min(255, s.shade + 18));
        if (r <= 1) {
            SetPixel(dc, x, y, c);
        } else {
            HBRUSH b = CreateSolidBrush(c);
            RECT rc{ x, y, x + r, y + r };
            FillRect(dc, &rc, b);
            DeleteObject(b);
        }
    }
    // subtle top/bottom vignette lines
    FillSolid(dc, RECT{ 0, 0, w, S(1) }, Blend(p.bg, p.white, 93, 7));
}

void DrawFishLogo(HDC dc, int cx, int y, const Palette& p) {
    const std::wstring fish = L"} <((((*>~";
    RECT r{ 0, y, S(960), y + S(56) };
    DrawTextBlock(dc, fish, r, RGB(250, 250, 252), gFontMono, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    // Santa hat over the fish (approximation of the winter theme seen in the reference screenshot).
    int hx = cx + S(2), hy = y + S(7);
    HBRUSH red = CreateSolidBrush(RGB(210, 44, 44));
    HPEN redPen = CreatePen(PS_SOLID, 1, RGB(160, 28, 28));
    HGDIOBJ ob = SelectObject(dc, red), op = SelectObject(dc, redPen);
    POINT hat[3] = { { hx - S(10), hy + S(13) }, { hx + S(2), hy - S(12) }, { hx + S(15), hy + S(13) } };
    Polygon(dc, hat, 3);
    SelectObject(dc, ob); SelectObject(dc, op);
    DeleteObject(red); DeleteObject(redPen);
    HBRUSH white = CreateSolidBrush(RGB(248, 248, 250));
    HPEN wp = CreatePen(PS_SOLID, 1, RGB(220, 224, 232));
    ob = SelectObject(dc, white); op = SelectObject(dc, wp);
    Ellipse(dc, hx - S(14), hy + S(10), hx + S(19), hy + S(17));
    Ellipse(dc, hx + S(2), hy - S(17), hx + S(11), hy - S(8));
    SelectObject(dc, ob); SelectObject(dc, op);
    DeleteObject(white); DeleteObject(wp);
}

void DrawTopDecor(HDC dc, const Palette& p) {
    // Small top-left utility glyphs, matching the minimal icon row in the reference UI.
    COLORREF c = p.dim;
    HBRUSH b = CreateSolidBrush(c);
    HPEN pen = CreatePen(PS_SOLID, S(1), c);
    HGDIOBJ ob = SelectObject(dc, b), op = SelectObject(dc, pen);
    RECT r1{ S(22), S(20), S(34), S(31) };
    RoundRect(dc, r1.left, r1.top, r1.right, r1.bottom, S(2), S(2));
    SelectObject(dc, ob); SelectObject(dc, op);
    DeleteObject(b); DeleteObject(pen);
    // triangle / cast icon
    b = CreateSolidBrush(Blend(p.dim, p.bg, 70, 30));
    ob = SelectObject(dc, b);
    POINT tri[3] = { { S(46), S(21) }, { S(58), S(31) }, { S(46), S(31) } };
    Polygon(dc, tri, 3);
    SelectObject(dc, ob);
    DeleteObject(b);
    // star icon
    RECT starR{ S(68), S(20), S(80), S(32) };
    DrawTextBlock(dc, L"*", starR, c, gFontSmall, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

void LayoutPrivacy(HDC dc, const Palette& p, int w, int h) {
    (void)w; (void)h;
    RECT panel{ S(150), S(180), S(810), S(520) };
    RoundRectC(dc, panel, S(10), p.card, p.border);
    RECT title{ S(182), S(204), S(780), S(240) };
    DrawTextBlock(dc, L"Privacy", title, p.text, gFontTitle, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    RECT body{ S(182), S(252), S(778), S(408) };
    std::wstring text =
        L"Ocean scans local game files, running processes, loaded modules, and system artifacts for cheats and bypasses.\n\n"
        L"All findings are stored on this PC in a local SQLite database and displayed on the localhost dashboard. "
        L"No findings, diagnostics, or telemetry are uploaded or fetched from the internet.\n\n"
        L"Continue only if you consent to this local scan.";
    DrawTextBlock(dc, text, body, p.muted, gFontNormal, DT_LEFT | DT_WORDBREAK);
    RECT bDecline{ S(510), S(444), S(650), S(486) };
    RECT bAccept{ S(668), S(444), S(808), S(486) };
    DrawButton(dc, p, bDecline, L"Decline", 0);
    DrawButton(dc, p, bAccept, L"Accept", 1);
    AddHit(bDecline, ACT_DECLINE);
    AddHit(bAccept, ACT_ACCEPT);
}

void LayoutMain(HDC dc, const Palette& p, int w, int h) {
    (void)w; (void)h;
    DrawTopDecor(dc, p);
    const int cx = S(480);
    DrawFishLogo(dc, cx, S(82), p);

    RECT title{ S(60), S(186), S(900), S(222) };
    DrawTextBlock(dc, L"Advanced automatic screensharing", title, p.text, gFontTitle,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    RECT sub{ S(60), S(224), S(900), S(244) };
    DrawTextBlock(dc, L"Ocean Anti-Cheat  •  POWERED BY ANTICHEAT.AC", sub, p.muted, gFontSmall,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    // Target game chips wrapped into two compact rows.
    RECT label{ S(40), S(264), S(920), S(284) };
    DrawTextBlock(dc, L"SELECT TARGET GAME(S)", label, p.dim, gFontSmall,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    struct GameItem { const wchar_t* label; int index; };
    std::vector<GameItem> items;
    items.push_back({ L"All Games", 0 });
    const auto& games = AllGameNames();
    for (size_t i = 0; i < games.size(); ++i) items.push_back({ games[i].c_str(), (int)i + 1 });
    int chipW = S(93), chipH = S(32), gap = S(6);
    int perRow = 8;
    bool allSelected = gSelectedGames.size() == games.size();
    for (size_t i = 0; i < items.size(); ++i) {
        int row = (int)(i / perRow), col = (int)(i % perRow);
        int rowCount = std::min<int>(perRow, (int)items.size() - row * perRow);
        int totalW = rowCount * chipW + (rowCount - 1) * gap;
        int startX = S(480) - totalW / 2;
        int chipY = S(292 + row * 38);
        RECT r{ startX + col * (chipW + gap), chipY, startX + col * (chipW + gap) + chipW, chipY + chipH };
        bool sel = (items[i].index == 0) ? allSelected : (gSelectedGames.count(items[i].label) > 0);
        DrawButton(dc, p, r, items[i].label, sel ? 2 : 0);
        AddHit(r, items[i].index == 0 ? ACT_ALL_GAMES : ACT_GAME, items[i].index);
    }

    // Progress bar and stage line.
    bool scanning = AppIsScanning();
    int prog = scanning ? AppProgress() : (gUiStats.scans > 0 ? 100 : 0);
    if (prog < 0) prog = 0; if (prog > 100) prog = 100;
    RECT pctRect{ S(208), S(370), S(300), S(390) };
    DrawTextBlock(dc, std::to_wstring(prog) + L"%", pctRect, p.muted, gFontSmall,
                  DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    RECT barBg{ S(208), S(396), S(752), S(402) };
    FillSolid(dc, barBg, Blend(p.bg, p.white, 86, 14));
    if (prog > 0) {
        RECT barFg{ barBg.left, barBg.top, barBg.left + (LONG)((barBg.right - barBg.left) * prog / 100), barBg.bottom };
        FillSolid(dc, barFg, RGB(235, 238, 246));
    }
    std::wstring stage;
    if (scanning) {
        std::wstring st = AppStatusText();
        if (st.empty()) st = L"Gathering files";
        stage = L"*  " + st;
    } else if (gUiStats.scans > 0) {
        stage = L"Scan complete - " + std::to_wstring(gUiStats.findings) + L" finding(s) captured";
    } else {
        stage = L"Ready - choose target games and start a scan";
    }
    RECT stageRect{ S(60), S(408), S(900), S(432) };
    DrawTextBlock(dc, stage, stageRect, p.muted, gFontSmall, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    // Action buttons row.
    int bw1 = S(166), bw2 = S(186), bw3 = S(98), bgap = S(10);
    int rowW = bw1 + bw2 + bw3 + 2 * bgap;
    int bx = S(480) - rowW / 2, by = S(448), bh = S(38);
    RECT bScan{ bx, by, bx + bw1, by + bh };
    bx += bw1 + bgap;
    RECT bDash{ bx, by, bx + bw2, by + bh };
    bx += bw2 + bgap;
    RECT bData{ bx, by, bx + bw3, by + bh };
    DrawButton(dc, p, bScan, scanning ? L"Scanning..." : L"Start Scan", scanning ? 0 : 1);
    if (!scanning) AddHit(bScan, ACT_SCAN);
    DrawButton(dc, p, bDash, L"Open Dashboard", 0);
    AddHit(bDash, ACT_DASHBOARD);
    DrawButton(dc, p, bData, L"Data", 0);
    AddHit(bData, ACT_DATA_FOLDER);

    // Footer statistics and localhost address.
    RECT statsRect{ S(40), S(518), S(920), S(538) };
    std::wstring stats = L"Latest findings: " + std::to_wstring(gUiStats.findings) +
                         L"   |   High / Critical: " + std::to_wstring(gUiStats.high) +
                         L"   |   Scans: " + std::to_wstring(gUiStats.scans);
    DrawTextBlock(dc, stats, statsRect, p.muted, gFontTiny, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    RECT urlRect{ S(40), S(548), S(920), S(568) };
    std::wstring url = AppServerUrl();
    DrawTextBlock(dc, url.empty() ? L"Local dashboard unavailable" : (L"Local dashboard: " + url),
                  urlRect, p.dim, gFontTiny, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    RECT foot{ S(40), S(596), S(920), S(616) };
    DrawTextBlock(dc, L"BOOT-SESSION ONLY  •  Local SQLite  •  Scan history clears on reboot", foot,
                  p.dim, gFontTiny, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

void Paint(HWND hwnd) {
    PAINTSTRUCT ps{};
    HDC dc = BeginPaint(hwnd, &ps);
    RECT rc{};
    GetClientRect(hwnd, &rc);
    int cw = rc.right - rc.left, ch = rc.bottom - rc.top;
    HDC mem = CreateCompatibleDC(dc);
    HBITMAP bmp = CreateCompatibleBitmap(dc, cw, ch);
    HGDIOBJ oldBmp = SelectObject(mem, bmp);
    Theme t = AppTheme();
    Palette p = MakePalette(t);
    DrawBackground(mem, cw, ch, p);
    gHits.clear();
    if (gShowConsent) LayoutPrivacy(mem, p, cw, ch);
    else LayoutMain(mem, p, cw, ch);
    BitBlt(dc, 0, 0, cw, ch, mem, 0, 0, SRCCOPY);
    SelectObject(mem, oldBmp);
    DeleteObject(bmp);
    DeleteDC(mem);
    EndPaint(hwnd, &ps);
}

void OnClick(HWND hwnd, int x, int y) {
    POINT pt{ x, y };
    for (const auto& h : gHits) {
        if (!PtInRect(&h.r, pt)) continue;
        switch (h.action) {
        case ACT_ACCEPT:
            AppSetConsent(true);
            gShowConsent = false;
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        case ACT_DECLINE:
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
            break;
        case ACT_ALL_GAMES:
            gSelectedGames.clear();
            for (auto& g : AllGameNames()) gSelectedGames.insert(g);
            AppSetSelectedGames(std::vector<std::wstring>(gSelectedGames.begin(), gSelectedGames.end()));
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        case ACT_GAME: {
            const auto& games = AllGameNames();
            if (h.index >= 1 && (size_t)h.index <= games.size()) {
                std::wstring g = games[(size_t)h.index - 1];
                if (gSelectedGames.count(g)) gSelectedGames.erase(g); else gSelectedGames.insert(g);
                AppSetSelectedGames(std::vector<std::wstring>(gSelectedGames.begin(), gSelectedGames.end()));
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            break;
        }
        case ACT_SCAN: {
            if (AppIsScanning()) break;
            std::vector<std::wstring> chosen;
            for (auto& g : AllGameNames()) if (gSelectedGames.count(g)) chosen.push_back(g);
            if (chosen.empty()) {
                AppSetStatus(0, L"Select at least one game before scanning.");
                InvalidateRect(hwnd, nullptr, FALSE);
                break;
            }
            AppStartScanAsync(chosen);
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        }
        case ACT_DASHBOARD: {
            std::wstring url = AppServerUrl();
            if (!url.empty()) ShellExecuteW(hwnd, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            break;
        }
        case ACT_DATA_FOLDER:
            ShellExecuteW(hwnd, L"open", util::StateDir().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            break;
        default: break;
        }
        break;
    }
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE:
        SetTimer(hwnd, ID_TIMER, 100, nullptr);
        return 0;
    case WM_TIMER:
        if (wp == ID_TIMER) {
            int p = AppProgress();
            if (AppIsScanning() || p != gLastProgress) {
                gLastProgress = p;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
        }
        return 0;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: Paint(hwnd); return 0;
    case WM_LBUTTONDOWN:
        OnClick(hwnd, GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
        return 0;
    case APP_WM_SCAN_DONE:
        RefreshUiData();
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, ID_TIMER);
        StopHttpServer();
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

int RunSelfTest() {
    int count = 0;
    long long scanId = 0;
    std::vector<std::wstring> games = AllGameNames();
    bool ok = AppRunScanSync(games, count, scanId);
    std::string js = "{\n  \"ok\": ";
    js += ok ? "true" : "false";
    js += ",\n  \"count\": " + std::to_string(count) + ",\n  \"scanId\": " + std::to_string(scanId);
    std::vector<Finding> recent;
    AppDb().GetRecent(12, recent);
    js += ",\n  \"recent\": [";
    for (size_t i = 0; i < recent.size(); ++i) {
        if (i) js += ",";
        js += "{\"game\":\"" + util::JsonEscapeUtf8(recent[i].game) + "\",\"category\":\"" +
              util::JsonEscapeUtf8(recent[i].category) + "\",\"name\":\"" + util::JsonEscapeUtf8(recent[i].name) +
              "\",\"severity\":\"" + util::JsonEscapeUtf8(recent[i].severity) + "\"}";
    }
    js += "]\n}\n";
    util::WriteFileUtf8(util::StateDir() + L"\\selftest.json", js);
    return ok ? 0 : 1;
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR lpCmdLine, int) {
    SetProcessDPIAware();
    HDC screen = GetDC(nullptr);
    if (screen) { gDpi = GetDeviceCaps(screen, LOGPIXELSX); ReleaseDC(nullptr, screen); }
    if (gDpi <= 0) gDpi = 96;
    std::wstring cmd = lpCmdLine ? lpCmdLine : L"";
    std::transform(cmd.begin(), cmd.end(), cmd.begin(), towlower);

    AppInitialize();
    gShowConsent = !AppConsent();
    for (auto& g : AppSelectedGames()) gSelectedGames.insert(g);
    RefreshUiData();

    if (cmd.find(L"--selftest") != std::wstring::npos) {
        int rc = RunSelfTest();
        AppShutdown();
        return rc;
    }
    bool serveOnly = cmd.find(L"--serve") != std::wstring::npos;
    std::wstring url;
    bool serverOk = StartHttpServer(47890, url);
    if (serveOnly) {
        if (!serverOk) { AppShutdown(); return 1; }
        while (true) Sleep(250);
        return 0;
    }

    HINSTANCE hi = hInstance;
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hi;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = nullptr;
    wc.lpszClassName = L"OceanReplicaWindow";
    RegisterClassExW(&wc);

    CreateFonts();
    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    RECT wr{ 0, 0, S(960), S(680) };
    AdjustWindowRectEx(&wr, style, FALSE, 0);
    HWND hwnd = CreateWindowExW(0, L"OceanReplicaWindow", L"Ocean Anti-Cheat",
                                style, CW_USEDEFAULT, CW_USEDEFAULT,
                                wr.right - wr.left, wr.bottom - wr.top,
                                nullptr, nullptr, hi, nullptr);
    if (!hwnd) {
        DestroyFonts();
        StopHttpServer();
        AppShutdown();
        return 1;
    }
    AppSetMainHwnd(hwnd);
    if (!serverOk) AppSetStatus(0, L"Local dashboard server could not start.");
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    DestroyFonts();
    AppShutdown();
    return 0;
}
