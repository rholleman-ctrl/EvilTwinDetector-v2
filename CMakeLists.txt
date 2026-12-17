cmake_minimum_required(VERSION 3.16)
project(EvilTwinDetector LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(evil_twin_detector
    src/main.cpp
    src/Utils.cpp
    src/WindowsWlanAdapter.cpp
    src/NetworkProbes.cpp
    src/DetectionEngine.cpp
    src/Reporters.cpp
    src/EvilTwinDetector.cpp
)

target_include_directories(evil_twin_detector PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_definitions(evil_twin_detector PRIVATE
    _WIN32_WINNT=0x0A00
    WIN32_LEAN_AND_MEAN
    NOMINMAX
)

target_link_libraries(evil_twin_detector PRIVATE
    wlanapi
    iphlpapi
    ws2_32
    winhttp
)

if(MSVC)
    target_compile_options(evil_twin_detector PRIVATE /W4 /EHsc)
else()
    target_compile_options(evil_twin_detector PRIVATE -Wall -Wextra -O2)
endif()
