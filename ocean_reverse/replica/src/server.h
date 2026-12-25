#pragma once
#include <string>

bool StartHttpServer(int preferredPort, std::wstring& outUrl);
void StopHttpServer();
