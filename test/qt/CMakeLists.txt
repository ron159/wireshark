# Standalone rendering regressions; does not require a Wireshark build.
cmake_minimum_required(VERSION 3.21)
project(wireshark_qt_style_tests LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_AUTOMOC ON)
find_package(Qt6 REQUIRED COMPONENTS Widgets)
get_filename_component(WIRESHARK_SOURCE_DIR "../.." ABSOLUTE)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/config.h" "")

add_executable(packet_list_style_test
    packet_list_style_test.cpp
    "${WIRESHARK_SOURCE_DIR}/ui/qt/utils/theme_styler.cpp"
    "${WIRESHARK_SOURCE_DIR}/ui/qt/utils/theme_styler.h"
    "${WIRESHARK_SOURCE_DIR}/ui/qt/utils/themes/color_math.cpp"
)
target_include_directories(packet_list_style_test PRIVATE
    "${CMAKE_CURRENT_BINARY_DIR}" "${WIRESHARK_SOURCE_DIR}")
target_link_libraries(packet_list_style_test PRIVATE Qt6::Widgets)
if(APPLE)
    enable_language(OBJCXX)
    target_sources(packet_list_style_test PRIVATE
        "${WIRESHARK_SOURCE_DIR}/ui/qt/utils/themes/native_push_button_mac.mm")
    find_library(APPKIT_FRAMEWORK AppKit REQUIRED)
    find_library(COREGRAPHICS_FRAMEWORK CoreGraphics REQUIRED)
    target_link_libraries(packet_list_style_test PRIVATE
        "${APPKIT_FRAMEWORK}" "${COREGRAPHICS_FRAMEWORK}")
endif()
enable_testing()
add_test(NAME packet_list_style COMMAND packet_list_style_test)

add_executable(packet_comparison_test
    packet_comparison_test.cpp
    "${WIRESHARK_SOURCE_DIR}/ui/qt/utils/packet_comparison.cpp"
)
target_include_directories(packet_comparison_test PRIVATE "${WIRESHARK_SOURCE_DIR}")
target_link_libraries(packet_comparison_test PRIVATE Qt6::Core)
add_test(NAME packet_comparison COMMAND packet_comparison_test)

add_executable(analysis_session_test
    analysis_session_test.cpp
    "${WIRESHARK_SOURCE_DIR}/ui/qt/utils/analysis_session.cpp"
)
target_include_directories(analysis_session_test PRIVATE "${WIRESHARK_SOURCE_DIR}")
target_link_libraries(analysis_session_test PRIVATE Qt6::Core)
add_test(NAME analysis_session COMMAND analysis_session_test)

add_executable(wireless_analysis_test
    wireless_analysis_test.cpp
    "${WIRESHARK_SOURCE_DIR}/ui/qt/utils/wireless_analysis.cpp"
)
target_include_directories(wireless_analysis_test PRIVATE "${WIRESHARK_SOURCE_DIR}")
target_link_libraries(wireless_analysis_test PRIVATE Qt6::Core)
add_test(NAME wireless_analysis COMMAND wireless_analysis_test)

add_executable(github_release_test
    github_release_test.cpp
    "${WIRESHARK_SOURCE_DIR}/ui/qt/utils/github_release.cpp"
)
target_include_directories(github_release_test PRIVATE "${WIRESHARK_SOURCE_DIR}")
target_link_libraries(github_release_test PRIVATE Qt6::Core)
add_test(NAME github_release COMMAND github_release_test)
