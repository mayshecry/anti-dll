#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace antidll {

struct ModuleRecord {
  std::wstring name;
  std::wstring path;
  std::size_t base{};
  std::size_t size{};
  bool in_import_graph{};
  bool in_loader{};
  bool hidden{};
  unsigned hook_count{};
  int risk{};
  std::wstring note;
  bool flagged{};
};

}