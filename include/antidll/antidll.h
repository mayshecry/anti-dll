#pragma once

#include <cstddef>
#include <cstdint>

#ifdef ANTIDLL_BUILD
#define ANTIDLL_API __declspec(dllexport)
#else
#define ANTIDLL_API __declspec(dllimport)
#endif

#define ANTIDLL_VERSION_MAJOR 1
#define ANTIDLL_VERSION_MINOR 0
#define ANTIDLL_VERSION_PATCH 0

#define ANTIDLL_REASON_MAX 160

#ifdef __cplusplus
extern "C" {
#endif

typedef enum AntidllLevel {
  ANTIDLL_LEVEL_CLEAN = 0,
  ANTIDLL_LEVEL_SUSPICIOUS = 1,
  ANTIDLL_LEVEL_INJECTED = 2
} AntidllLevel;

typedef struct AntidllModule {
  const wchar_t* name;
  const wchar_t* path;
  uintptr_t base;
  unsigned long size;
  unsigned hook_count;
  int risk;
  AntidllLevel level;
  const wchar_t* reason;
} AntidllModule;

typedef struct AntidllReport {
  AntidllLevel level;
  unsigned module_count;
  AntidllModule* modules;
  unsigned flagged_count;
  unsigned hooked_count;
  unsigned hidden_count;
  unsigned scan_runtime_ms;
} AntidllReport;

typedef void* AntidllHandle;

ANTIDLL_API AntidllHandle AntidllCreate(void);
ANTIDLL_API int AntidllScan(AntidllHandle handle, AntidllReport* out);
ANTIDLL_API int AntidllReportFree(AntidllReport* report);
ANTIDLL_API void AntidllDestroy(AntidllHandle handle);
ANTIDLL_API const char* AntidllVersion(void);
ANTIDLL_API const wchar_t* AntidllLevelName(AntidllLevel level);

#ifdef __cplusplus
}
#endif