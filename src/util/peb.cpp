#include "util/peb.hpp"

#include <windows.h>
#include <winternl.h>
#include <intrin.h>

namespace antidll {
namespace {

struct LdrEntryLayout {
  void* load_order_link[2];
  LIST_ENTRY in_memory_order;
  void* init_order_link[2];
  void* dll_base;
  void* entry_point;
  unsigned long size_of_image;
  UNICODE_STRING full_name;
  UNICODE_STRING base_name;
};

PPEB CurrentPeb() {
#if defined(_WIN64)
  return reinterpret_cast<PPEB>(__readgsqword(0x60));
#else
  return reinterpret_cast<PPEB>(__readfsdword(0x30));
#endif
}

std::wstring FromUnicode(const UNICODE_STRING& value) {
  if (!value.Buffer || value.Length == 0) return {};
  const std::size_t length = value.Length / sizeof(wchar_t);
  return std::wstring(value.Buffer, length);
}

}

std::vector<LoaderModule> WalkLoaderMemoryOrder() {
  std::vector<LoaderModule> modules;
  PPEB peb = CurrentPeb();
  if (!peb || !peb->Ldr) return modules;
  const PLIST_ENTRY head = &peb->Ldr->InMemoryOrderModuleList;
  PLIST_ENTRY current = head->Flink;
  if (!current) return modules;

  while (current != head) {
    auto* entry = CONTAINING_RECORD(current, LdrEntryLayout, in_memory_order);
    if (entry->dll_base) {
      LoaderModule module;
      module.base = reinterpret_cast<std::size_t>(entry->dll_base);
      module.size = static_cast<std::size_t>(entry->size_of_image);
      module.full_name = FromUnicode(entry->full_name);
      module.base_name = FromUnicode(entry->base_name);
      modules.push_back(std::move(module));
    }
    current = current->Flink;
  }

  return modules;
}

}