#pragma once

#include <vector>

#include "common/model.hpp"

namespace antidll {

void ScanForInlineHooks(std::vector<ModuleRecord>& records);

}