#include "screenshot.h"
#include "util.h"
#include <windows.h>
#include <vector>

std::wstring ScreenshotPath() {
    return util::StateDir() + L"\\screenshots\\latest.bmp";
}

bool CaptureLocalScreenshot(std::wstring& outPath, std::wstring& outDetail) {
    outPath.clear();
    outDetail.clear();
    HDC screen = GetDC(nullptr);
    if (!screen) return false;
    int w = GetSystemMetrics(SM_CXSCREEN);
    int h = GetSystemMetrics(SM_CYSCREEN);
    if (w <= 0 || h <= 0 || w > 7680 || h > 4320) {
        ReleaseDC(nullptr, screen);
        return false;
    }
    HDC mem = CreateCompatibleDC(screen);
    if (!mem) { ReleaseDC(nullptr, screen); return false; }

    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h; // top-down DIB
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* bits = nullptr;
    HBITMAP bmp = CreateDIBSection(screen, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!bmp || !bits) {
        if (bmp) DeleteObject(bmp);
        DeleteDC(mem);
        ReleaseDC(nullptr, screen);
        return false;
    }
    HGDIOBJ old = SelectObject(mem, bmp);
    BOOL ok = BitBlt(mem, 0, 0, w, h, screen, 0, 0, SRCCOPY | CAPTUREBLT);
    GdiFlush();
    SelectObject(mem, old);

    bool saved = false;
    if (ok) {
        std::wstring path = ScreenshotPath();
        util::EnsureDir(util::DirName(path));
        HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f != INVALID_HANDLE_VALUE) {
            const DWORD pixelBytes = (DWORD)w * (DWORD)h * 4u;
            BITMAPFILEHEADER fh{};
            fh.bfType = 0x4D42;
            fh.bfOffBits = (DWORD)(sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER));
            fh.bfSize = fh.bfOffBits + pixelBytes;
            BITMAPINFOHEADER ih = bmi.bmiHeader;
            ih.biSizeImage = pixelBytes;
            DWORD written = 0;
            BOOL w1 = WriteFile(f, &fh, sizeof(fh), &written, nullptr);
            BOOL w2 = w1 && WriteFile(f, &ih, sizeof(ih), &written, nullptr);
            BOOL w3 = w2 && WriteFile(f, bits, pixelBytes, &written, nullptr);
            CloseHandle(f);
            if (w3 && written == pixelBytes) {
                saved = true;
                outPath = path;
                outDetail = L"Captured desktop " + std::to_wstring(w) + L"x" + std::to_wstring(h) + L" (BMP, local only)";
            }
        }
    }

    DeleteObject(bmp);
    DeleteDC(mem);
    ReleaseDC(nullptr, screen);
    return saved;
}
