cmake_minimum_required(VERSION 3.10)

project(SolanaFuzzer VERSION 1.0.5 LANGUAGES C)

set(CMAKE_C_STANDARD 11)

if(NOT DEFINED ENV{FLEX_SDK})
    message(FATAL_ERROR "Environment variable FLEX_SDK is not set")
endif()
set(SDK_DIR "$ENV{FLEX_SDK}")
set(LIBSOL_DIR "../libsol")

add_compile_options(-g -ggdb2 -O3)
# libsol is instrumented too, so libFuzzer gets coverage feedback from it and the sanitizers check it
add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=undefined)

# Build with code coverage generation
if(CODE_COVERAGE)
    if(CMAKE_C_COMPILER_ID MATCHES "(Apple)?[Cc]lang")
        add_compile_options(-fprofile-instr-generate -fcoverage-mapping)
        add_link_options(-fprofile-instr-generate -fcoverage-mapping)
    elseif(CMAKE_C_COMPILER_ID MATCHES "GNU")
        add_compile_options(-fprofile-arcs -ftest-coverage)
        link_libraries(gcov)
    else()
        message(FATAL_ERROR "Unsupported compiler used with code coverage generation")
    endif()
endif()

# Same sources as the libsol unit tests: every libsol file except the tests, with the host mocks
file(GLOB LIBSOL_SOURCES ${LIBSOL_DIR}/*.c ${LIBSOL_DIR}/mock/*.c)
list(FILTER LIBSOL_SOURCES EXCLUDE REGEX "_test\\.c$")

add_library(sol
    ${LIBSOL_SOURCES}
    ${SDK_DIR}/src/os_printf.c
    ${SDK_DIR}/lib_standard_app/base58.c
)
target_include_directories(sol PUBLIC
    ${LIBSOL_DIR}/include
    ${LIBSOL_DIR}/mock
    ${SDK_DIR}/include
    ${SDK_DIR}/io/include
    ${SDK_DIR}/target/flex/include
    ${SDK_DIR}/lib_standard_app
)

add_executable(fuzz_message fuzz_message.c)

target_link_libraries(fuzz_message PUBLIC sol)
target_link_options(fuzz_message PUBLIC -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined)
