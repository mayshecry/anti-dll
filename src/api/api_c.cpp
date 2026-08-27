#include "antidll/antidll.h"

#include <windows.h>

#include <cstring>
#include <new>
#include <string>
#include <vector>

#include "scanner/orchestrator.hpp"

namespace {

wchar_t* DuplicateWide(const std::wstring& source) {
  const std::size_t length = source.size();
  wchar_t* buffer = new wchar_t[length + 1];
  if (length > 0) std::memcpy(buffer, source.data(), length * sizeof(wchar_t));
  buffer[length] = L'\0';
  return buffer;
}

long long QueryFrequency() {
  LARGE_INTEGER value{};
  QueryPerformanceFrequency(&value);
  return value.QuadPart;
}

long long QueryNow() {
  LARGE_INTEGER value{};
  QueryPerformanceCounter(&value);
  return value.QuadPart;
}

}

extern "C" {

using antidll::ModuleRecord;
using antidll::RunScan;

AntidllHandle AntidllCreate(void) {
  return reinterpret_cast<AntidllHandle>(new char());
}

int AntidllScan(AntidllHandle handle, AntidllReport* out) {
  (void)handle;
  if (!out) return 0;

  const long long frequency = QueryFrequency();
  const long long started = QueryNow();
  const std::vector<ModuleRecord> records = RunScan();
  const long long finished = QueryNow();

  std::vector<AntidllModule> staging(records.size());
  unsigned flagged = 0;
  unsigned hooked = 0;
  unsigned hidden = 0;
  AntidllLevel overall = ANTIDLL_LEVEL_CLEAN;

  for (std::size_t i = 0; i < records.size(); ++i) {
    const ModuleRecord& record = records[i];
    AntidllModule& module = staging[i];
    module.name = DuplicateWide(record.name);
    module.path = DuplicateWide(record.path);
    module.base = record.base;
    module.size = static_cast<unsigned long>(record.size);
    module.hook_count = record.hook_count;
    module.risk = record.risk;
    module.reason = DuplicateWide(record.note);
    module.level = record.flagged ? ANTIDLL_LEVEL_INJECTED : ANTIDLL_LEVEL_CLEAN;

    if (record.flagged) ++flagged;
    if (record.hook_count > 0) ++hooked;
    if (record.hidden) ++hidden;

    if (record.flagged) {
      overall = ANTIDLL_LEVEL_INJECTED;
    } else if (overall != ANTIDLL_LEVEL_INJECTED &&
               (record.hidden || record.hook_count > 0)) {
      overall = ANTIDLL_LEVEL_SUSPICIOUS;
    }
  }

  AntidllModule* array = nullptr;
  if (!staging.empty()) {
    array = new AntidllModule[staging.size()];
    std::memcpy(array, staging.data(), staging.size() * sizeof(AntidllModule));
  }

  out->level = overall;
  out->module_count = static_cast<unsigned>(staging.size());
  out->modules = array;
  out->flagged_count = flagged;
  out->hooked_count = hooked;
  out->hidden_count = hidden;
  out->scan_runtime_ms = (frequency > 0)
                             ? static_cast<unsigned>((finished - started) * 1000 / frequency)
                             : 0;
  return 1;
}

int AntidllReportFree(AntidllReport* report) {
  if (!report) return 0;
  if (report->modules) {
    for (unsigned i = 0; i < report->module_count; ++i) {
      delete[] report->modules[i].name;
      delete[] report->modules[i].path;
      delete[] report->modules[i].reason;
    }
    delete[] report->modules;
  }
  std::memset(report, 0, sizeof(AntidllReport));
  return 1;
}

void AntidllDestroy(AntidllHandle handle) {
  delete reinterpret_cast<char*>(handle);
}

const char* AntidllVersion(void) {
  return "1.0.0";
}

const wchar_t* AntidllLevelName(AntidllLevel level) {
  switch (level) {
    case ANTIDLL_LEVEL_CLEAN:
      return L"CLEAN";
    case ANTIDLL_LEVEL_SUSPICIOUS:
      return L"SUSPICIOUS";
    case ANTIDLL_LEVEL_INJECTED:
      return L"INJECTED";
    default:
      return L"UNKNOWN";
  }
}

}