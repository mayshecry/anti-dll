cmake_minimum_required(VERSION 3.16)
project(antidll LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS UNICODE)

set(ANTIDLL_SOURCES
    src/api/api_c.cpp
    src/api/dllmain.cpp
    src/detector/enum_modules.cpp
    src/detector/import_graph.cpp
    src/detector/hook_scan.cpp
    src/detector/heuristics.cpp
    src/scanner/orchestrator.cpp
    src/util/winutil.cpp
    src/util/peb.cpp
)

add_library(antidll SHARED ${ANTIDLL_SOURCES})
target_include_directories(antidll PUBLIC include PRIVATE src)
target_compile_definitions(antidll PRIVATE ANTIDLL_BUILD)
set_target_properties(antidll PROPERTIES OUTPUT_NAME antidll PREFIX "")

add_library(antitest SHARED app/sample/testcore.cpp)
set_target_properties(antitest PROPERTIES OUTPUT_NAME antitest PREFIX "")

add_executable(antidll_runner app/main.cpp)
target_include_directories(antidll_runner PRIVATE include)
target_link_libraries(antidll_runner PRIVATE antidll)

if(MINGW)
  target_link_options(antidll_runner PRIVATE -static)
  target_link_options(antidll PRIVATE -static)
  target_link_options(antitest PRIVATE -static)
endif()

if(MSVC)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()