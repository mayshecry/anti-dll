#include "detector/import_graph.hpp"

#include <windows.h>

#include <string>
#include <vector>

#include "util/winutil.hpp"

namespace antidll {
namespace {

std::vector<std::wstring> ImportDescriptorsOf(const void* base) {
  std::vector<std::wstring> names;
  if (!base) return names;
  const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
  if (dos->e_magic != IMAGE_DOS_SIGNATURE) return names;
  const LONG raw_offset = dos->e_lfanew;
  if (raw_offset <= 0 || raw_offset > 0x2000000) return names;
  const std::size_t nt_offset = static_cast<std::size_t>(raw_offset);
  const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(
      reinterpret_cast<const unsigned char*>(base) + nt_offset);
  if (nt->Signature != IMAGE_NT_SIGNATURE) return names;
  const std::size_t image_size = static_cast<std::size_t>(nt->OptionalHeader.SizeOfImage);
  if (image_size == 0 || nt_offset + 0x200 > image_size) return names;

  const IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
  if (!dir.VirtualAddress || !dir.Size) return names;
  const std::size_t dir_address = static_cast<std::size_t>(dir.VirtualAddress);
  const std::size_t dir_end = dir_address + static_cast<std::size_t>(dir.Size);
  if (dir_address >= image_size || dir_end > image_size) return names;

  const auto* descriptor = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(
      reinterpret_cast<const unsigned char*>(base) + dir_address);

  for (std::size_t count = 0; count < 8192 && descriptor->Name; ++count) {
    const char* name = reinterpret_cast<const char*>(
        reinterpret_cast<const unsigned char*>(base) + descriptor->Name);
    std::wstring wide = ToLower(ToWide(name));
    if (!wide.empty()) names.push_back(std::move(wide));
    ++descriptor;
  }
  return names;
}

}

void ResolveImportGraph(std::vector<ModuleRecord>& records) {
  for (ModuleRecord& record : records) record.in_import_graph = false;

  const void* process_base = GetModuleHandleW(nullptr);
  std::vector<bool> known(records.size(), false);
  bool found_process = false;

  for (std::size_t i = 0; i < records.size(); ++i) {
    if (records[i].base == reinterpret_cast<std::size_t>(process_base)) {
      known[i] = true;
      found_process = true;
      break;
    }
  }

  if (!found_process) return;

  bool changed = true;
  while (changed) {
    changed = false;
    for (std::size_t i = 0; i < records.size(); ++i) {
      if (!known[i]) continue;
      MEMORY_BASIC_INFORMATION memory{};
      const void* address = reinterpret_cast<const void*>(records[i].base);
      if (!VirtualQuery(address, &memory, sizeof(memory))) continue;
      if (memory.State != MEM_COMMIT) continue;
      if (memory.Protect == PAGE_NOACCESS || (memory.Protect & PAGE_GUARD)) continue;
      std::vector<std::wstring> deps = ImportDescriptorsOf(address);
      for (const std::wstring& dep : deps) {
        for (std::size_t j = 0; j < records.size(); ++j) {
          if (!known[j] && dep == ToLower(records[j].name)) {
            known[j] = true;
            changed = true;
          }
        }
      }
    }
  }

  for (std::size_t i = 0; i < records.size(); ++i) records[i].in_import_graph = known[i];
}

}