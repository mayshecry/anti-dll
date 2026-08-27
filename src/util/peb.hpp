#pragma once

#include <cstddef>
#include <vector>
#include <string>

namespace antidll {

struct LoaderModule {
  std::size_t base{};
  std::size_t size{};
  std::wstring full_name;
  std::wstring base_name;
};

std::vector<LoaderModule> WalkLoaderMemoryOrder();

}