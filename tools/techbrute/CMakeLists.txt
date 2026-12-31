cmake_minimum_required(VERSION 3.16)
project(techBrute VERSION 0.3.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(techbrute techbrute.cpp)
target_compile_options(techbrute PRIVATE -Wall -Wextra -Wpedantic)
install(TARGETS techbrute RUNTIME DESTINATION bin)

# The graphical workspace is built when Qt 6 Widgets development files are
# available. The CLI remains independently buildable on minimal recovery media.
find_package(Qt6 COMPONENTS Widgets QUIET)
if(Qt6Widgets_FOUND)
    add_executable(techbrute-gui techbrute-gui.cpp)
    set_target_properties(techbrute-gui PROPERTIES AUTOMOC ON)
    target_link_libraries(techbrute-gui PRIVATE Qt6::Widgets)
    target_compile_options(techbrute-gui PRIVATE -Wall -Wextra -Wpedantic)
    install(TARGETS techbrute-gui RUNTIME DESTINATION bin)
    message(STATUS "techBrute GUI enabled (Qt 6 Widgets)")
else()
    message(STATUS "Qt 6 Widgets not found; building CLI only. Install qt6-base-dev to enable -g.")
endif()
