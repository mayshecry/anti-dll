#include "detector/enum_modules.hpp"

#include <windows.h>
#include <tlhelp32.h>

#include "util/peb.hpp"

namespace antidll {

void FillFromSnapshot(std::vector<ModuleRecord>& modules) {
  const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                                                   GetCurrentProcessId());
  if (snapshot == INVALID_HANDLE_VALUE) return;

  MODULEENTRY32W entry{};
  entry.dwSize = sizeof(MODULEENTRY32W);
  if (Module32FirstW(snapshot, &entry)) {
    do {
      ModuleRecord record;
      record.base = reinterpret_cast<std::size_t>(entry.modBaseAddr);
      record.size = static_cast<std::size_t>(entry.modBaseSize);
      record.path = entry.szExePath;
      record.name = entry.szModule;
      modules.push_back(std::move(record));
    } while (Module32NextW(snapshot, &entry));
  }
  CloseHandle(snapshot);
}

void MarkLoaderPresence(std::vector<ModuleRecord>& records) {
  if (records.empty()) return;
  auto loader = WalkLoaderMemoryOrder();
  for (ModuleRecord& record : records) {
    for (const LoaderModule& item : loader) {
      if (item.base == record.base) {
        record.in_loader = true;
        break;
      }
    }
    record.hidden = !record.in_loader;
  }
}

}