set_project("triskelion")
set_version("0.1.0")
set_languages("c99")
set_warnings("all", "extra")

if is_plat("windows") then
    add_cflags("/TC", "/WX")
end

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

target("triskelion192_tests")
    set_kind("binary")
    set_default(false)
    add_deps("triskelion192")
    add_files("tests/c/triskelion192_tests.c")
    add_tests("default")
target_end()
