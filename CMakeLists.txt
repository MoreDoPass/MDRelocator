cmake_minimum_required(VERSION 3.22)

if(NOT DEFINED VCPKG_TARGET_TRIPLET)
    set(VCPKG_TARGET_TRIPLET "x64-windows" CACHE STRING "Vcpkg target triplet")
endif()

if(NOT DEFINED CMAKE_TOOLCHAIN_FILE)
    set(CMAKE_TOOLCHAIN_FILE "C:/Dev/vcpkg/scripts/buildsystems/vcpkg.cmake" CACHE STRING "Vcpkg toolchain file")
endif()

project(MDRelocator LANGUAGES CXX)

find_package(capstone CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)

add_library(MDRelocator STATIC
    include/mdreloc/BaseTypes.h
    include/mdreloc/Disassembler.h
    include/mdreloc/IMemorySource.h
    include/mdreloc/PatternScanner.h
    include/mdreloc/PeParser.h
    include/mdreloc/PeTypes.h
    include/mdreloc/RelocationTypes.h
    include/mdreloc/SymbolRelocator.h
    include/mdreloc/SymbolStorage.h
    include/mdreloc/SymbolTypes.h
    src/Disassembler.cpp
    src/PatternScanner.cpp
    src/PeParser.cpp
    src/RelocationTypes.cpp
    src/SymbolRelocator.cpp
    src/SymbolStorage.cpp
)

add_library(MDRelocator::MDRelocator ALIAS MDRelocator)

target_include_directories(MDRelocator PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

target_compile_features(MDRelocator PUBLIC cxx_std_20)

target_link_libraries(MDRelocator PRIVATE
    capstone::capstone
    nlohmann_json::nlohmann_json
)

if(WIN32)
    target_compile_definitions(MDRelocator PRIVATE
        NOMINMAX
        WIN32_LEAN_AND_MEAN
        UNICODE
        _UNICODE
    )
endif()