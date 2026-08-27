#include <windows.h>

extern "C" __declspec(dllexport) void AntiTestPing(void) {
}

extern "C" __declspec(dllexport) int AntiTestValue(void) {
  return 42;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
  (void)hinstDLL;
  (void)fdwReason;
  (void)lpvReserved;
  return TRUE;
}