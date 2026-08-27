# antidll

Self-contained Windows library that detects DLLs injected into its hosting process,
delivered as a clean C API so it can be embedded into any application. The repo builds
a shared library (`antidll.dll`), a console test harness (`antidll_runner.exe`), and a
tiny injectable sample (`antitest.dll`) so the detector can be exercised end to end.

## Layout

    include/antidll/       public headers
      antidll.h            C API
      cpp_api.hpp          RAII convenience wrapper
    src/
      api/                 C API implementation and DllMain
      detector/            one translation unit per detection technique
      scanner/             orchestrator that runs all detectors and aggregates
      util/                shared helpers (strings, PEB access)
      common/              internal data model shared by detectors
    app/
      main.cpp             antidll_runner.exe test harness
      sample/testcore.cpp  antitest.dll, a DLL loaded at runtime to prove detection
    scripts/
      build.bat            MSVC build
      run.bat              runs the runner with the sample DLL next to it

## Detection techniques

Each detector lives in its own file under `src/detector` and feeds the shared model:

- enum_modules  - lists every mapped module via a kernel-backed toolhelp snapshot and
                  cross-checks it against the PEB loader list. A module visible to
                  toolhelp but missing from the loader list is hidden.
- import_graph  - builds the transitive closure of import descriptors of the hosting
                  image plus every module it loads, resolving the complete set of
                  modules that the loader is allowed to have loaded. Anything mapped
                  that is not in that closure cannot have arrived through a normal
                  import and is treated as injected.
- hook_scan     - inspects the prologue bytes of sensitive system functions for
                  jmp/call trampolines that an injected DLL would install.
- heuristics    - scores each module by placement, system-path membership, being
                  absent from the loader enumeration, and hook evidence.

The orchestrator combines the detectors into a single report with a CLEAN /
SUSPICIOUS / INJECTED verdict per module and for the process.

## Build

Visual Studio (generates `bin\Release`):

    scripts\build.bat
    scripts\run.bat

MinGW-w64 or any CMake generator:

    cmake -S . -B build
    cmake --build build --config Release

Artifacts land in `build/bin`: `antidll.dll`, `antidll_runner.exe`, `antitest.dll`.
Run `antidll_runner.exe` from that directory; it scans the clean process, loads
`antitest.dll` to simulate a late injection, then scans again and shows the flagged
module.

## Embedding in another application

Link `antidll.dll` (import library) and use the C API:

    #include <antidll/antidll.h>

    AntidllHandle handle = AntidllCreate();
    AntidllReport report = {};
    if (AntidllScan(handle, &report)) {
        if (report.level != ANTIDLL_LEVEL_CLEAN) { ... }
        AntidllReportFree(&report);
    }
    AntidllDestroy(handle);

Or use the C++ wrapper:

    #include <antidll/cpp_api.hpp>

    antidllcpp::Monitor monitor;
    antidllcpp::ScanOutcome outcome = monitor.Scan();

The report returns every module with base address, size, hook count, risk score,
per-module verdict, and a human-readable reason string, plus aggregate flagged /
hooked / hidden counters and the scan duration in milliseconds. All strings are
managed by the library and released with `AntidllReportFree`.

## Notes

Windows-only and 64-bit oriented (the PEB walk falls back to 32-bit offsets
automatically). This is a defensive integrity helper, not a guarantee: manual-map
techniques that stay invisible to both toolhelp and the loader lists are outside this
detector's scope by design.

## Portability of the built binaries

Under MinGW the CMake build passes `-static`, so `antidll_runner.exe`, `antidll.dll`
and `antitest.dll` embed the C++ runtime and only depend on the OS-provided UCRT plus
`KERNEL32.dll` (and each other, in the runner's case). Without this flag, MinGW links
`libgcc_s_seh-1.dll`, `libstdc++-6.dll` and `libwinpthread-1.dll` dynamically. The
same effect is enabled for MSVC by pinning a static runtime library
(`CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`), which removes the VCRUNTIME dependency.
Command-line builds can add `-static` (MinGW) or `/MT` (MSVC) to get the same result.