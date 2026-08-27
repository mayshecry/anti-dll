#include "detector/heuristics.hpp"

#include <windows.h>

#include <string>
#include <vector>

#include "util/winutil.hpp"

namespace antidll {
namespace {

std::wstring WindowsPath() {
  wchar_t buffer[MAX_PATH] = {};
  const UINT length = GetWindowsDirectoryW(buffer, MAX_PATH);
  return std::wstring(buffer, length);
}

const wchar_t* kSuspiciousSegments[] = {
    L"\\temp\\",
    L"\\tmp\\",
    L"\\appdata\\local\\temp\\",
    L"\\appdata\\roaming\\",
    L"\\desktop",
    L"\\downloads",
    L"\\programdata\\",
};

void ReportNote(std::wstring& note, const wchar_t* addition) {
  if (note.empty()) {
    note = addition;
    return;
  }
  note += L"; ";
  note += addition;
}

}

void ScoreByHeuristics(std::vector<ModuleRecord>& records) {
  const std::vector<std::wstring> system_prefix = {
      ToLower(WindowsPath()) + L"\\",
      L"c:\\windows\\",
  };
  const std::size_t segment_count =
      sizeof(kSuspiciousSegments) / sizeof(kSuspiciousSegments[0]);

  for (ModuleRecord& record : records) {
    record.risk = 0;
    record.note.clear();
    record.flagged = false;

    const std::wstring low_path = ToLower(record.path);

    bool under_windows = false;
    for (const std::wstring& prefix : system_prefix) {
      if (StartsWith(low_path, prefix) || record.path.empty()) {
        under_windows = true;
        break;
      }
    }

    if (!record.in_import_graph && !under_windows) {
      record.risk += 3;
      ReportNote(record.note, L"not reachable through import graph");
    }

    if (record.hidden) {
      record.risk += 2;
      ReportNote(record.note, L"absent from loader enumeration");
    }

    if (record.hook_count > 0) {
      record.risk += 2;
      ReportNote(record.note, L"inline hook detected");
    }

    for (std::size_t i = 0; i < segment_count; ++i) {
      if (!record.note.empty()) break;
      if (low_path.find(kSuspiciousSegments[i]) != std::wstring::npos) {
        record.risk += 1;
        ReportNote(record.note, L"loaded from transient location");
        break;
      }
    }

    if (record.name.empty()) {
      record.risk += 1;
      ReportNote(record.note, L"module name unavailable");
    }

    record.flagged = record.risk > 0;
  }
}

}