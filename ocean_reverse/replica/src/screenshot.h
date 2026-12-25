#pragma once
#include <string>

// Captures the local desktop into %LOCALAPPDATA%\Ocean\advent\screenshots\latest.bmp.
// Returns false when no interactive desktop is available or writing fails.
bool CaptureLocalScreenshot(std::wstring& outPath, std::wstring& outDetail);
std::wstring ScreenshotPath();
