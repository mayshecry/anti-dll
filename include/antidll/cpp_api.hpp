#pragma once

#include "antidll/antidll.h"

#include <string>
#include <vector>

namespace antidllcpp {

struct Entry {
  std::wstring name;
  std::wstring path;
  uintptr_t base;
  unsigned long size;
  unsigned hook_count;
  int risk;
  AntidllLevel level;
  std::wstring reason;
};

struct ScanOutcome {
  AntidllLevel level;
  std::vector<Entry> modules;
  unsigned flagged_count;
  unsigned hooked_count;
  unsigned hidden_count;
  unsigned runtime_ms;
};

class Monitor {
 public:
  Monitor() : handle_(AntidllCreate()) {}
  ~Monitor() {
    if (handle_) AntidllDestroy(handle_);
  }

  Monitor(const Monitor&) = delete;
  Monitor& operator=(const Monitor&) = delete;

  bool Valid() const { return handle_ != nullptr; }

  ScanOutcome Scan() {
    ScanOutcome out{};
    AntidllReport raw{};
    if (!handle_ || !AntidllScan(handle_, &raw)) return out;
    out.level = raw.level;
    out.flagged_count = raw.flagged_count;
    out.hooked_count = raw.hooked_count;
    out.hidden_count = raw.hidden_count;
    out.runtime_ms = raw.scan_runtime_ms;
    out.modules.reserve(raw.module_count);
    for (unsigned i = 0; i < raw.module_count; ++i) {
      const AntidllModule& m = raw.modules[i];
      Entry e;
      e.name = m.name ? m.name : L"";
      e.path = m.path ? m.path : L"";
      e.base = m.base;
      e.size = m.size;
      e.hook_count = m.hook_count;
      e.risk = m.risk;
      e.level = m.level;
      e.reason = m.reason ? m.reason : L"";
      out.modules.push_back(std::move(e));
    }
    AntidllReportFree(&raw);
    return out;
  }

private:
  AntidllHandle handle_;
};

}