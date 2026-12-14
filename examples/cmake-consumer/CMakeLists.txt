cmake_minimum_required(VERSION 3.16)
project(triskelion_consumer LANGUAGES C)

find_package(triskelion 0.1 REQUIRED)

add_executable(consumer main.c)
target_link_libraries(consumer PRIVATE
    triskelion::triskelion192
    triskelion::triskelion384
)
