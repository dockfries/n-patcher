cmake_minimum_required(VERSION 3.16)
project(NPatcher VERSION 0.3.7.221 LANGUAGES CXX)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 4)
    message(FATAL_ERROR "SA-MP servers are 32-bit x86; configure a 32-bit toolchain (for Visual Studio use -A Win32).")
endif()

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(NPatcher SHARED src/npatcher.cpp)
set_target_properties(NPatcher PROPERTIES PREFIX "" OUTPUT_NAME "NPatcher")

if(MSVC)
    target_sources(NPatcher PRIVATE src/npatcher.def)
    set_property(TARGET NPatcher APPEND PROPERTY LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/npatcher.def")
    target_compile_options(NPatcher PRIVATE /W4)
else()
    target_compile_options(NPatcher PRIVATE -O2 -Wall -Wextra -Wpedantic -fno-exceptions -fno-rtti -fvisibility=hidden)
    target_link_options(NPatcher PRIVATE -Wl,-z,noexecstack)
    target_link_libraries(NPatcher PRIVATE dl)
endif()
