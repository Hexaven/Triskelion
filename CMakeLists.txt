cmake_minimum_required(VERSION 3.16)

project(triskelion VERSION 0.1.1 LANGUAGES C)

include(CTest)
include(CMakePackageConfigHelpers)

option(TRISKELION_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(TRISKELION384_PORTABLE_MUL "Force portable C99 64x64-to-128 multiply" OFF)
option(TRISKELION_BUILD_OPENSSL_BENCH "Build OpenSSL AES-GCM/ChaCha20 benchmark" OFF)

if(MSVC)
    add_compile_options(
        $<$<CONFIG:Release>:/O2>
        $<$<CONFIG:Release>:/Ob2>
        $<$<CONFIG:Release>:/Oi>
    )
else()
    add_compile_options($<$<CONFIG:Release>:-O3>)
endif()

add_library(triskelion192 STATIC c/src/triskelion192.c)
add_library(triskelion::triskelion192 ALIAS triskelion192)
target_include_directories(triskelion192 PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/c/include>
    $<INSTALL_INTERFACE:include>
)
target_compile_features(triskelion192 PUBLIC c_std_99)
set_target_properties(triskelion192 PROPERTIES
    C_EXTENSIONS OFF
    C_STANDARD_REQUIRED ON
    POSITION_INDEPENDENT_CODE ON
)

add_library(triskelion384 STATIC c/src/triskelion384.c)
add_library(triskelion::triskelion384 ALIAS triskelion384)
target_include_directories(triskelion384 PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/c/include>
    $<INSTALL_INTERFACE:include>
)
target_compile_features(triskelion384 PUBLIC c_std_99)
set_target_properties(triskelion384 PROPERTIES
    C_EXTENSIONS OFF
    C_STANDARD_REQUIRED ON
    POSITION_INDEPENDENT_CODE ON
)
if(TRISKELION384_PORTABLE_MUL)
    target_compile_definitions(triskelion384 PRIVATE TRISKELION384_PORTABLE_MUL)
endif()

add_executable(triskelion192_cli c/tools/triskelion192_cli.c)
target_link_libraries(triskelion192_cli PRIVATE triskelion192)
set_target_properties(triskelion192_cli PROPERTIES
    OUTPUT_NAME triskelion192
    C_EXTENSIONS OFF
    C_STANDARD_REQUIRED ON
)

add_executable(triskelion192_bench c/tools/triskelion192_bench.c)
target_link_libraries(triskelion192_bench PRIVATE triskelion192)
set_target_properties(triskelion192_bench PROPERTIES
    C_EXTENSIONS OFF
    C_STANDARD_REQUIRED ON
)

add_executable(triskelion384_bench c/tools/triskelion384_bench.c)
target_link_libraries(triskelion384_bench PRIVATE triskelion384)
set_target_properties(triskelion384_bench PROPERTIES
    C_EXTENSIONS OFF
    C_STANDARD_REQUIRED ON
)
if(TRISKELION384_PORTABLE_MUL)
    target_compile_definitions(triskelion384_bench PRIVATE TRISKELION384_PORTABLE_MUL)
endif()

add_executable(triskelion_multistream_bench c/tools/multistream_bench.c)
target_link_libraries(triskelion_multistream_bench PRIVATE
    triskelion192
    triskelion384
)
set_target_properties(triskelion_multistream_bench PROPERTIES
    C_EXTENSIONS OFF
    C_STANDARD_REQUIRED ON
)

if(TRISKELION_BUILD_OPENSSL_BENCH)
    find_package(OpenSSL REQUIRED)
    add_executable(openssl_bench c/tools/openssl_bench.c)
    target_link_libraries(openssl_bench PRIVATE OpenSSL::Crypto)
    set_target_properties(openssl_bench PROPERTIES
        C_EXTENSIONS OFF
        C_STANDARD_REQUIRED ON
    )
endif()

if(MSVC)
    target_compile_options(triskelion192 PRIVATE /W4)
    target_compile_options(triskelion384 PRIVATE /W4)
    target_compile_options(triskelion192_cli PRIVATE /W4)
    target_compile_options(triskelion192_bench PRIVATE /W4)
    target_compile_options(triskelion384_bench PRIVATE /W4)
    target_compile_options(triskelion_multistream_bench PRIVATE /W4)
    if(TRISKELION_BUILD_OPENSSL_BENCH)
        target_compile_options(openssl_bench PRIVATE /W4)
    endif()
    if(TRISKELION_WARNINGS_AS_ERRORS)
        target_compile_options(triskelion192 PRIVATE /WX)
        target_compile_options(triskelion384 PRIVATE /WX)
        target_compile_options(triskelion192_cli PRIVATE /WX)
        target_compile_options(triskelion192_bench PRIVATE /WX)
        target_compile_options(triskelion384_bench PRIVATE /WX)
        target_compile_options(triskelion_multistream_bench PRIVATE /WX)
        if(TRISKELION_BUILD_OPENSSL_BENCH)
            target_compile_options(openssl_bench PRIVATE /WX)
        endif()
    endif()
else()
    target_compile_options(triskelion192 PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    target_compile_options(triskelion384 PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    target_compile_options(triskelion192_cli PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    target_compile_options(triskelion192_bench PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    target_compile_options(triskelion384_bench PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    target_compile_options(triskelion_multistream_bench PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    if(TRISKELION_BUILD_OPENSSL_BENCH)
        target_compile_options(openssl_bench PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    endif()
    if(TRISKELION_WARNINGS_AS_ERRORS)
        target_compile_options(triskelion192 PRIVATE -Werror)
        target_compile_options(triskelion384 PRIVATE -Werror)
        target_compile_options(triskelion192_cli PRIVATE -Werror)
        target_compile_options(triskelion192_bench PRIVATE -Werror)
        target_compile_options(triskelion384_bench PRIVATE -Werror)
        target_compile_options(triskelion_multistream_bench PRIVATE -Werror)
        if(TRISKELION_BUILD_OPENSSL_BENCH)
            target_compile_options(openssl_bench PRIVATE -Werror)
        endif()
    endif()
endif()

if(BUILD_TESTING)
    add_executable(triskelion192_tests tests/c/triskelion192_tests.c)
    target_link_libraries(triskelion192_tests PRIVATE triskelion192)
    set_target_properties(triskelion192_tests PROPERTIES
        C_EXTENSIONS OFF
        C_STANDARD_REQUIRED ON
    )
    if(MSVC)
        target_compile_options(triskelion192_tests PRIVATE /W4)
        if(TRISKELION_WARNINGS_AS_ERRORS)
            target_compile_options(triskelion192_tests PRIVATE /WX)
        endif()
    else()
        target_compile_options(triskelion192_tests PRIVATE
            -Wall -Wextra -Wpedantic -Wconversion
        )
        if(TRISKELION_WARNINGS_AS_ERRORS)
            target_compile_options(triskelion192_tests PRIVATE -Werror)
        endif()
    endif()
    add_test(NAME triskelion192_tests COMMAND triskelion192_tests)

    add_executable(triskelion384_tests tests/c/triskelion384_tests.c)
    target_link_libraries(triskelion384_tests PRIVATE triskelion384)
    set_target_properties(triskelion384_tests PROPERTIES
        C_EXTENSIONS OFF
        C_STANDARD_REQUIRED ON
    )
    if(MSVC)
        target_compile_options(triskelion384_tests PRIVATE /W4)
        if(TRISKELION_WARNINGS_AS_ERRORS)
            target_compile_options(triskelion384_tests PRIVATE /WX)
        endif()
    else()
        target_compile_options(triskelion384_tests PRIVATE
            -Wall -Wextra -Wpedantic -Wconversion
        )
        if(TRISKELION_WARNINGS_AS_ERRORS)
            target_compile_options(triskelion384_tests PRIVATE -Werror)
        endif()
    endif()
    add_test(NAME triskelion384_tests COMMAND triskelion384_tests)
endif()

install(TARGETS triskelion192 triskelion384 triskelion192_cli triskelion192_bench triskelion384_bench triskelion_multistream_bench
    EXPORT triskelionTargets
    ARCHIVE DESTINATION lib
    RUNTIME DESTINATION bin
    INCLUDES DESTINATION include
)
install(FILES c/include/triskelion192.h DESTINATION include)
install(FILES c/include/triskelion384.h DESTINATION include)
install(EXPORT triskelionTargets
    FILE triskelionTargets.cmake
    NAMESPACE triskelion::
    DESTINATION lib/cmake/triskelion
)

configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/c/cmake/triskelionConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/triskelionConfig.cmake
    INSTALL_DESTINATION lib/cmake/triskelion
)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/triskelionConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/triskelionConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/triskelionConfigVersion.cmake
    DESTINATION lib/cmake/triskelion
)
