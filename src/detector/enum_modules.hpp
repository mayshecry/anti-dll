#pragma once

#include <vector>

#include "common/model.hpp"

namespace antidll {

void FillFromSnapshot(std::vector<ModuleRecord>& records);
void MarkLoaderPresence(std::vector<ModuleRecord>& records);

}