set_project("triskelion")
set_version("0.1.2")
set_languages("c99")
set_warnings("all", "extra")

if is_plat("windows") then
    add_cflags("/TC", "/WX")
end

if is_mode("release") then
    add_defines("NDEBUG")
    if is_plat("windows") then
        add_cflags("/O2", "/Ob2", "/Oi")
    else
        add_cflags("-O3")
    end
end

option("portable-384-mul")
    set_default(false)
    set_showmenu(true)
    set_description("Force portable C99 64x64-to-128 multiplication")
    add_defines("TRISKELION384_PORTABLE_MUL")
option_end()

target("triskelion192")
    set_kind("static")
    add_files("c/src/triskelion192.c")
    add_includedirs("c/include", {public = true})
    add_headerfiles("c/include/(triskelion192.h)")
target_end()

target("triskelion192_cli")
    set_kind("binary")
    set_basename("triskelion192")
    add_deps("triskelion192")
    add_files("c/tools/triskelion192_cli.c")
target_end()

target("triskelion192_bench")
    set_kind("binary")
    add_deps("triskelion192")
    add_files("c/tools/triskelion192_bench.c")
target_end()

target("triskelion384")
    set_kind("static")
    add_files("c/src/triskelion384.c")
    add_includedirs("c/include", {public = true})
    add_headerfiles("c/include/(triskelion384.h)")
    add_options("portable-384-mul")
target_end()

target("triskelion384_bench")
    set_kind("binary")
    add_deps("triskelion384")
    add_files("c/tools/triskelion384_bench.c")
    add_options("portable-384-mul")
target_end()

target("triskelion_multistream_bench")
    set_kind("binary")
    add_deps("triskelion192", "triskelion384")
    add_files("c/tools/multistream_bench.c")
target_end()

target("triskelion192_tests")
    set_kind("binary")
    set_default(false)
    add_deps("triskelion192")
    add_files("tests/c/triskelion192_tests.c")
    add_tests("default")
target_end()

target("triskelion384_tests")
    set_kind("binary")
    set_default(false)
    add_deps("triskelion384")
    add_files("tests/c/triskelion384_tests.c")
    add_tests("default")
target_end()
