cmake_minimum_required(VERSION 3.16)
project(pcrypt VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(PCRYPT_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(PCRYPT_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

add_library(pcrypt STATIC
    src/aes.c
    src/sha256.c
    src/hmac.c
    src/pbkdf2.c
    src/secure.c
    src/filecrypt.c
)

target_include_directories(pcrypt PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

add_executable(pcrypt-cli src/cli.c)
set_target_properties(pcrypt-cli PROPERTIES OUTPUT_NAME pcrypt)
target_link_libraries(pcrypt-cli PRIVATE pcrypt)

enable_testing()

add_executable(test_primitives tests/test_primitives.c)
target_link_libraries(test_primitives PRIVATE pcrypt)
add_test(NAME primitives COMMAND test_primitives)

add_executable(test_files tests/test_files.c)
target_link_libraries(test_files PRIVATE pcrypt)
add_test(NAME files COMMAND test_files)

add_executable(test_terminal tests/test_terminal.c)
target_compile_definitions(test_terminal PRIVATE _XOPEN_SOURCE=700 $<$<PLATFORM_ID:Darwin>:_DARWIN_C_SOURCE>)
add_test(NAME terminal COMMAND test_terminal $<TARGET_FILE:pcrypt-cli>)
set_tests_properties(terminal PROPERTIES TIMEOUT 20)

foreach(target pcrypt pcrypt-cli test_primitives test_files test_terminal)
    target_compile_definitions(${target} PRIVATE _POSIX_C_SOURCE=200809L _FILE_OFFSET_BITS=64)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
        if(PCRYPT_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
        if(PCRYPT_SANITIZERS)
            target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(${target} PRIVATE -fsanitize=address,undefined)
        endif()
    endif()
endforeach()

add_test(NAME cli COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cli.sh $<TARGET_FILE:pcrypt-cli>)
