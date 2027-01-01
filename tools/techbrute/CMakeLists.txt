cmake_minimum_required(VERSION 3.16)
project(techBrute VERSION 0.3.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(techbrute techbrute.cpp techbrute_sanitize.cpp techbrute_partition_sanitize.cpp)
target_link_libraries(techbrute PRIVATE pam)
target_compile_options(techbrute PRIVATE -Wall -Wextra -Wpedantic)
install(TARGETS techbrute RUNTIME DESTINATION bin)

# /ptemp: native tRE tree copier plus timing planner. The copier refuses same-filesystem
# destinations until the sanitize controller can prove a completed range is stable.
add_executable(techbrute-ptemp-plan techbrute-ptemp-plan.cpp)
target_compile_options(techbrute-ptemp-plan PRIVATE -Wall -Wextra -Wpedantic)
install(TARGETS techbrute-ptemp-plan RUNTIME DESTINATION bin)
add_executable(techbrute-ptemp-copy techbrute-ptemp-copy.cpp)
target_compile_options(techbrute-ptemp-copy PRIVATE -Wall -Wextra -Wpedantic)
install(TARGETS techbrute-ptemp-copy RUNTIME DESTINATION bin)

# Electrical telemetry daemon. Hardware sensor paths and safety thresholds
# are supplied by the administrator; no unsupported sensor is fabricated.
add_executable(techpowerdetector techpowerdetector.cpp)
target_compile_options(techpowerdetector PRIVATE -Wall -Wextra -Wpedantic)
install(TARGETS techpowerdetector RUNTIME DESTINATION bin)
install(PROGRAMS techpowerdetector_discover.py DESTINATION bin RENAME techpowerdetector-discover)

# systemd ExecStopPost notifier: reports normal exits, signals and OOM kills.
add_executable(techpowerdetector-exit-notify techpowerdetector_exit_notify.cpp)
target_compile_options(techpowerdetector-exit-notify PRIVATE -Wall -Wextra -Wpedantic)
install(TARGETS techpowerdetector-exit-notify RUNTIME DESTINATION bin)

# Independent policy broker owns the privileged USB port-control boundary.
add_executable(techportbroker techportbroker.cpp techportbroker_hardware.cpp techportbroker_sensors.cpp)
target_compile_options(techportbroker PRIVATE -Wall -Wextra -Wpedantic)
install(TARGETS techportbroker RUNTIME DESTINATION bin)
install(FILES techportbroker.service DESTINATION lib/systemd/system)
install(FILES techpowerdetector.sysusers DESTINATION lib/sysusers.d)
install(FILES techpowerdetector.conf.example
    DESTINATION etc RENAME techpowerdetector.conf.example)
install(FILES techpowerdetector.service
    DESTINATION lib/systemd/system)
install(FILES TECHPOWERDETECTOR_PROTOCOL.md
    DESTINATION share/doc/techbrute)

# The graphical workspace is built when Qt 6 Widgets development files are
# available. The CLI remains independently buildable on minimal recovery media.
find_package(Qt6 COMPONENTS Widgets QUIET)
if(Qt6Widgets_FOUND)
    add_executable(techbrute-gui
        techbrute-gui.cpp
        TechBruteBlur.h
    )
    set_target_properties(techbrute-gui PROPERTIES AUTOMOC ON)
    target_link_libraries(techbrute-gui PRIVATE Qt6::Widgets)

    # Enable compositor-owned techBlur on Wayland when the Qt Wayland client
    # and private QPA development interfaces are installed. Other platforms
    # retain window opacity and rounded corners without pretending to blur.
    find_package(Qt6 COMPONENTS WaylandClient WaylandClientPrivate QUIET)
    find_package(Qt6 COMPONENTS GuiPrivate QUIET)
    if(TARGET Qt6::WaylandClient AND TARGET Qt6::WaylandClientPrivate AND
       TARGET Qt6::GuiPrivate)
        # Qt's helper generates both the client bindings and protocol interface
        # symbols. Do not separately run wayland-scanner private-code here:
        # that would define the same *_interface symbols twice.
        qt_generate_wayland_protocol_client_sources(techbrute-gui FILES
            ${CMAKE_CURRENT_SOURCE_DIR}/tech-blur-v1.xml
        )
        target_link_libraries(techbrute-gui PRIVATE Qt6::WaylandClient Qt6::WaylandClientPrivate Qt6::GuiPrivate)
        target_compile_definitions(techbrute-gui PRIVATE TECHBRUTE_HAS_TECHBLUR=1)
        message(STATUS "techBrute GUI techBlur integration enabled")
    else()
        message(STATUS "Qt Wayland client development files or wayland-scanner unavailable; techBlur integration disabled")
    endif()
    target_compile_options(techbrute-gui PRIVATE -Wall -Wextra -Wpedantic)
    install(TARGETS techbrute-gui RUNTIME DESTINATION bin)
    message(STATUS "techBrute GUI enabled (Qt 6 Widgets)")
else()
    message(STATUS "Qt 6 Widgets not found; building CLI only. Install qt6-base-dev to enable -g.")
endif()
