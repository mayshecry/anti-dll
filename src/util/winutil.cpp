#include "util/winutil.hpp"

#include <windows.h>
#include <cwctype>

namespace antidll {

std::wstring ToWide(const char* narrow) {
  if (!narrow || !*narrow) return {};
  const int needed = MultiByteToWideChar(CP_UTF8, 0, narrow, -1, nullptr, 0);
  if (needed <= 0) return {};
  std::wstring out(static_cast<std::size_t>(needed - 1), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, narrow, -1, &out[0], needed);
  return out;
}

std::wstring ToLower(std::wstring text) {
  for (wchar_t& c : text) c = static_cast<wchar_t>(std::towlower(static_cast<wint_t>(c)));
  return text;
}

bool StartsWith(const std::wstring& value, const std::wstring& prefix) {
  if (prefix.size() > value.size()) return false;
  return value.compare(0, prefix.size(), prefix) == 0;
}

}