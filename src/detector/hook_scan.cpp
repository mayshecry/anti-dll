#include "detector/hook_scan.hpp"

#include <windows.h>

#include <cstring>

namespace antidll {
namespace {

struct Target {
  const wchar_t* module;
  const char* symbol;
};

const Target kTargets[] = {
    {L"ntdll.dll", "NtAllocateVirtualMemory"},
    {L"ntdll.dll", "NtProtectVirtualMemory"},
    {L"ntdll.dll", "NtWriteVirtualMemory"},
    {L"ntdll.dll", "NtCreateThreadEx"},
    {L"ntdll.dll", "NtOpenProcess"},
    {L"ntdll.dll", "NtQuerySystemInformation"},
    {L"kernel32.dll", "LoadLibraryA"},
    {L"kernel32.dll", "LoadLibraryW"},
    {L"kernel32.dll", "VirtualAlloc"},
    {L"kernel32.dll", "CreateFileW"},
    {L"user32.dll", "MessageBoxA"},
};

bool IsPossibleHook(const unsigned char* code) {
  if (code[0] == 0xE9) return true;
  if (code[0] == 0xE8) return true;
  if (code[0] == 0xEB) return true;
  if (code[0] == 0xFF && code[1] == 0x25) return true;
  if (code[0] == 0x68 && code[4] == 0xE9) return true;
  if (code[0] == 0xB8 && code[5] == 0xE9) return true;
  return false;
}

}

void ScanForInlineHooks(std::vector<ModuleRecord>& records) {
  for (const Target& target : kTargets) {
    HMODULE module = GetModuleHandleW(target.module);
    if (!module) continue;
    FARPROC function = GetProcAddress(module, target.symbol);
    if (!function) continue;

    unsigned char prologue[16] = {};
    const SIZE_T bytes = 16;
    SIZE_T read = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<LPCVOID>(function),
                           prologue, bytes, &read)) continue;
    if (read < 6) continue;
    if (!IsPossibleHook(prologue)) continue;

    for (ModuleRecord& record : records) {
      if (record.base == reinterpret_cast<std::size_t>(module)) {
        ++record.hook_count;
        break;
      }
    }
  }
}

}