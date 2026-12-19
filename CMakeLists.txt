cmake_minimum_required(VERSION 3.20)
project(arrow_cdata_guard VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

function(acg_set_warnings target_name)
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /W4 /permissive- /utf-8 /EHsc)
    else()
        target_compile_options(${target_name} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endfunction()

add_library(arrow_cdata_guard_lib STATIC
    src/diagnostics.cpp
    src/json.cpp
    src/schema_validator.cpp
    src/array_validator.cpp
    src/lifecycle_guard.cpp
    src/analyzer.cpp
)
target_include_directories(arrow_cdata_guard_lib
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)
acg_set_warnings(arrow_cdata_guard_lib)

add_executable(arrow-cdata-guard
    src/main.cpp
)
target_link_libraries(arrow-cdata-guard PRIVATE arrow_cdata_guard_lib)
acg_set_warnings(arrow-cdata-guard)

include(CTest)
if(BUILD_TESTING)
    add_executable(arrow_cdata_guard_tests
        tests/test_main.cpp
    )
    target_link_libraries(arrow_cdata_guard_tests PRIVATE arrow_cdata_guard_lib)
    acg_set_warnings(arrow_cdata_guard_tests)
    add_test(NAME arrow_cdata_guard_tests COMMAND arrow_cdata_guard_tests)
endif()
