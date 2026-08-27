#pragma once

#include <vector>

#include "common/model.hpp"

namespace antidll {

void ResolveImportGraph(std::vector<ModuleRecord>& records);

}