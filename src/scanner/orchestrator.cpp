#include "scanner/orchestrator.hpp"

#include "detector/enum_modules.hpp"
#include "detector/heuristics.hpp"
#include "detector/hook_scan.hpp"
#include "detector/import_graph.hpp"

namespace antidll {

std::vector<ModuleRecord> RunScan() {
  std::vector<ModuleRecord> records;
  FillFromSnapshot(records);
  MarkLoaderPresence(records);
  ResolveImportGraph(records);
  ScanForInlineHooks(records);
  ScoreByHeuristics(records);
  return records;
}

}