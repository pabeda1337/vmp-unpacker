cmake_minimum_required(VERSION 3.25)
project(vmp_unpacker LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(LibLZMA REQUIRED)

add_executable(vmp_unpacker
    main.cpp
    pattern.cpp
    entropy.cpp
    pe.cpp
    detector.cpp
    lzma_decompress.cpp
    unpacker.cpp
    io.cpp
    includes.h
    types.h
    bytes.h
    pattern.h
    entropy.h
    pe.h
    detector.h
    lzma_decompress.h
    unpacker.h
    io.h
)
target_link_libraries(vmp_unpacker PRIVATE LibLZMA::LibLZMA)

if(MSVC)
    target_compile_options(vmp_unpacker PRIVATE /W4 /permissive- /Zc:__cplusplus)
else()
    target_compile_options(vmp_unpacker PRIVATE -Wall -Wextra -Wpedantic)
endif()
