#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <string>

#include "antidll/antidll.h"

namespace {

std::wstring Widen(const char* narrow) {
  if (!narrow || !*narrow) return {};
  const int needed = MultiByteToWideChar(CP_UTF8, 0, narrow, -1, nullptr, 0);
  if (needed <= 0) return {};
  std::wstring out(static_cast<std::size_t>(needed - 1), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, narrow, -1, &out[0], needed);
  return out;
}

std::wstring BaseHex(std::uintptr_t value) {
  const wchar_t* digits = L"0123456789ABCDEF";
  wchar_t body[17] = {};
  std::size_t index = sizeof(body) - 1;
  do {
    body[--index] = digits[value & 0xF];
    value >>= 4;
  } while (value);
  std::wstring out = L"0x";
  out.append(body + index);
  return out;
}

void DumpReport(const wchar_t* title, const AntidllReport& report) {
  std::wstring sep(72, L'-');
  wprintf(L"%ls\n%ls\n", sep.c_str(), title);
  wprintf(L"overall level : %ls\n", AntidllLevelName(report.level));
  wprintf(L"modules       : %u   flagged: %u   hooked: %u   hidden: %u   runtime: %u ms\n",
          report.module_count, report.flagged_count, report.hooked_count,
          report.hidden_count, report.scan_runtime_ms);

  for (unsigned i = 0; i < report.module_count; ++i) {
    const AntidllModule& module = report.modules[i];
    const wchar_t* marker = module.level == ANTIDLL_LEVEL_CLEAN ? L"   " : L">>>";
    wprintf(L"%ls %-22ls %ls size=%lu risk=%d hooks=%u %ls\n",
            marker,
            module.name ? module.name : L"(unknown)",
            BaseHex(module.base).c_str(),
            module.size,
            module.risk,
            module.hook_count,
            module.reason ? module.reason : L"");
  }
}

}

int main() {
  SetConsoleOutputCP(CP_UTF8);
  wprintf(L"antidll %ls - self injection detector\n", Widen(AntidllVersion()).c_str());

  AntidllHandle handle = AntidllCreate();
  if (!handle) {
    wprintf(L"failed to create monitor\n");
    return 1;
  }

  AntidllReport report{};
  AntidllScan(handle, &report);
  DumpReport(L"scan: baseline (clean process)", report);
  AntidllReportFree(&report);

  wprintf(L"\nloading antitest.dll to simulate a late-injected module...\n");
  HMODULE loaded = LoadLibraryW(L"antitest.dll");
  if (!loaded) loaded = LoadLibraryW(L"libantitest.dll");
  if (loaded) {
    FARPROC ping = GetProcAddress(loaded, "AntiTestPing");
    if (ping) ping();
    wprintf(L"antitest.dll loaded at %ls\n", BaseHex(reinterpret_cast<std::uintptr_t>(loaded)).c_str());
  } else {
    wprintf(L"antitest.dll could not be loaded (place it next to the exe)\n");
  }

  AntidllScan(handle, &report);
  DumpReport(L"scan: after late load", report);
  AntidllReportFree(&report);

  if (loaded) FreeLibrary(loaded);
  AntidllDestroy(handle);
  return 0;
}