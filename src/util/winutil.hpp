#pragma once

#include <string>

namespace antidll {

std::wstring ToWide(const char* narrow);
std::wstring ToLower(std::wstring text);
bool StartsWith(const std::wstring& value, const std::wstring& prefix);

}