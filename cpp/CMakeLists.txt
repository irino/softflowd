cmake_minimum_required(VERSION 3.16)
project(softflowd+ VERSION 0.0.1 LANGUAGES CXX)

# Applied at directory scope (not just to a single target) because
# SOFTFLOWD_CPP_LOGIC_SOURCES, which includes softflowd.cpp, is compiled
# directly into more than one target below (softflow_core, softflowd+),
# not solely reused via the object library.
add_compile_definitions(
    SOFTFLOWDPP_NAME="${PROJECT_NAME}"
    SOFTFLOWDPP_VERSION="${PROJECT_VERSION}")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif()

# Following the practices described in the article
# ( https://mecanik.dev/ja/posts/c++-vs-rust-memory-safety-practical-examples-with-modern-c++/ ),
# warnings and sanitizers are enabled by default so undefined behavior is
# easy to catch during development.
add_compile_options(
  -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion
  -Wnon-virtual-dtor -Woverloaded-virtual -Wnull-dereference
)

option(SOFTFLOWD_CPP_ENABLE_SANITIZERS "Enable AddressSanitizer/UndefinedBehaviorSanitizer" ON)
if(SOFTFLOWD_CPP_ENABLE_SANITIZERS AND CMAKE_BUILD_TYPE STREQUAL "Debug")
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

find_library(PCAP_LIBRARY pcap REQUIRED)
find_package(Threads REQUIRED)

# The sources follow the files of the C version, one file for each group of
# functions: softflowd.cpp holds main(), run_file.cpp and run_live.cpp the loops
# of the capture file and of the live capture, run_common.cpp what they share,
# and flow / flow_runtime / packet / capture / options /
# stats / format / log / sender / netsock / control / daemon_setup hold the
# other groups (see ClaudeOutputDocument.en.md for the table).
# export_fixed.cpp / export_template.cpp /
# export_record.cpp / export_common.cpp / psamp.cpp / ntopng.cpp / daemon.cpp are kept as separate files mirroring
# the original project's own per-file boundaries. softflowctl.cpp is compiled
# separately below, since -- like the original -- it is its own standalone
# client program, not part of softflowd's own logic.
set(SOFTFLOWD_CPP_LOGIC_SOURCES
  src/softflowd.cpp
  src/flow.cpp
  src/flow_runtime.cpp
  src/options.cpp
  src/format.cpp
  src/log.cpp
  src/stats.cpp
  src/packet.cpp
  src/sender.cpp
  src/capture.cpp
  src/netsock.cpp
  src/control.cpp
  src/run_common.cpp
  src/run_file.cpp
  src/run_live.cpp
  src/daemon_setup.cpp
  src/export_common.cpp
  src/export_fixed.cpp
  src/export_template.cpp
  src/export_record.cpp
  src/psamp.cpp
  src/ntopng.cpp
  src/daemon.cpp
)

# Compiled once, with SOFTFLOWD_CPP_NO_MAIN (which compiles out softflowd.cpp,
# main() included, run_file.cpp, run_live.cpp and control.cpp), as an object library that the test
# executables link against, since each test supplies its own main().
add_library(softflow_core OBJECT ${SOFTFLOWD_CPP_LOGIC_SOURCES})
target_include_directories(softflow_core PUBLIC include)
target_link_libraries(softflow_core PUBLIC ${PCAP_LIBRARY})

# Original: --enable-ntopng (default NO). Sends the flows to ntopng 6.0 or
# later over ZeroMQ with -v ntopng.
option(SOFTFLOWD_CPP_NTOPNG "Enable flow sending to ntopng with ZeroMQ" OFF)
option(SOFTFLOWD_CPP_DOC_WARN_AS_ERROR "Make the doc target fail on a Doxygen warning" OFF)
if(SOFTFLOWD_CPP_NTOPNG)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(ZMQ REQUIRED IMPORTED_TARGET libzmq)
  target_compile_definitions(softflow_core PUBLIC SOFTFLOWD_CPP_HAVE_ZMQ)
  target_link_libraries(softflow_core PUBLIC PkgConfig::ZMQ)
endif()
target_compile_definitions(softflow_core PUBLIC SOFTFLOWD_CPP_NO_MAIN)

# softflowctl.cpp likewise contains both shared control-protocol wire
# helpers (read_line/write_line/ControlClient, used by softflowd.cpp's
# control-socket server as well as by softflowctl itself) and its own
# main(), also guarded by SOFTFLOWD_CPP_NO_MAIN. Compiled once, without main,
# as its own small object library so both softflowd+ and the test
# binaries can link the protocol helpers without duplicating them.
add_library(softflowctl_lib OBJECT src/softflowctl.cpp)
target_include_directories(softflowctl_lib PUBLIC include)
target_compile_definitions(softflowctl_lib PRIVATE SOFTFLOWD_CPP_NO_MAIN)

# The softflowd+ daemon executable: SOFTFLOWD_CPP_LOGIC_SOURCES compiled
# directly (with main() included, since SOFTFLOWD_CPP_NO_MAIN is not defined
# for this target), linked against softflowctl_lib for the control-socket
# wire-protocol helpers.
add_executable(softflowd+ ${SOFTFLOWD_CPP_LOGIC_SOURCES})
target_include_directories(softflowd+ PRIVATE include)
target_link_libraries(softflowd+ PRIVATE ${PCAP_LIBRARY} softflowctl_lib Threads::Threads)
if(SOFTFLOWD_CPP_NTOPNG)
  target_compile_definitions(softflowd+ PRIVATE SOFTFLOWD_CPP_HAVE_ZMQ)
  target_link_libraries(softflowd+ PRIVATE PkgConfig::ZMQ)
endif()

# The standalone softflowctl+ client tool (original: softflowctl.c):
# src/softflowctl.cpp compiled directly, with its own main() included.
add_executable(softflowctl+ src/softflowctl.cpp)
target_include_directories(softflowctl+ PRIVATE include)

# The flow collector (original: softflowd_collector.c): the decoder and the
# output in src/collector.cpp, compiled once as an object library for the
# program and for its test; src/softflowd_collector.cpp is the main program.
add_library(collector_lib OBJECT src/collector.cpp)
target_include_directories(collector_lib PUBLIC include)
add_executable(softflowd_collector+ src/softflowd_collector.cpp $<TARGET_OBJECTS:collector_lib>)
target_include_directories(softflowd_collector+ PRIVATE include)

enable_testing()

add_executable(test_flow_table tests/test_flow_table.cpp)
target_link_libraries(test_flow_table PRIVATE softflow_core)
add_test(NAME flow_table COMMAND test_flow_table)

add_executable(test_packet_parser tests/test_packet_parser.cpp)
target_link_libraries(test_packet_parser PRIVATE softflow_core)
add_test(NAME packet_parser COMMAND test_packet_parser)

add_executable(test_netflow1 tests/test_netflow1.cpp)
target_link_libraries(test_netflow1 PRIVATE softflow_core)
add_test(NAME netflow1 COMMAND test_netflow1)

add_executable(test_netflow5 tests/test_netflow5.cpp)
target_link_libraries(test_netflow5 PRIVATE softflow_core)
add_test(NAME netflow5 COMMAND test_netflow5)


add_executable(test_ipfix tests/test_ipfix.cpp)
target_link_libraries(test_ipfix PRIVATE softflow_core)
add_test(NAME ipfix COMMAND test_ipfix)

add_executable(test_ntopng tests/test_ntopng.cpp)
target_link_libraries(test_ntopng PRIVATE softflow_core)
add_test(NAME ntopng COMMAND test_ntopng)

add_executable(test_psamp tests/test_psamp.cpp)
target_link_libraries(test_psamp PRIVATE softflow_core)
add_test(NAME psamp COMMAND test_psamp)

add_executable(test_daemon tests/test_daemon.cpp)
target_link_libraries(test_daemon PRIVATE softflow_core)
add_test(NAME daemon COMMAND test_daemon)

add_executable(test_options tests/test_options.cpp)
target_link_libraries(test_options PRIVATE softflow_core)
add_test(NAME options COMMAND test_options)

add_executable(test_collector tests/test_collector.cpp $<TARGET_OBJECTS:collector_lib>)
target_include_directories(test_collector PRIVATE include)
add_test(NAME collector COMMAND test_collector)

add_executable(test_softflowctl tests/test_softflowctl.cpp)
target_link_libraries(test_softflowctl PRIVATE softflowctl_lib Threads::Threads)
add_test(NAME softflowctl COMMAND test_softflowctl)

# API documentation: `cmake --build <dir> --target doc` writes HTML to
# <dir>/doc/html. Not part of the default build, and skipped when Doxygen is
# not installed. With -DSOFTFLOWD_CPP_DOC_WARN_AS_ERROR=ON a Doxygen warning, such as
# an undocumented declaration, fails it (the doc job of CI). A Doxygen comment keeps what the C version does as
# "@original" (see DOXYGEN_ALIASES), next to the description of the C++ code.
find_package(Doxygen OPTIONAL_COMPONENTS dot)
if(DOXYGEN_FOUND)
  set(DOXYGEN_PROJECT_NAME "softflowd+")
  set(DOXYGEN_PROJECT_NUMBER "${PROJECT_VERSION}")
  set(DOXYGEN_PROJECT_BRIEF "C++ rewrite of softflowd, a NetFlow / IPFIX exporter")
  set(DOXYGEN_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/doc")
  set(DOXYGEN_RECURSIVE YES)
  set(DOXYGEN_FILE_PATTERNS "*.hpp" "*.cpp" "*.md")
  set(DOXYGEN_EXCLUDE_PATTERNS "*/build*/*")
  set(DOXYGEN_USE_MDFILE_AS_MAINPAGE "${CMAKE_CURRENT_SOURCE_DIR}/README.en.md")
  set(DOXYGEN_EXTRACT_STATIC YES)
  set(DOXYGEN_EXTRACT_ANON_NSPACES YES)
  set(DOXYGEN_BUILTIN_STL_SUPPORT YES)
  set(DOXYGEN_QUIET YES)
  set(DOXYGEN_WARN_IF_UNDOCUMENTED YES)
  set(DOXYGEN_WARN_NO_PARAMDOC NO)
  if(SOFTFLOWD_CPP_DOC_WARN_AS_ERROR)
    set(DOXYGEN_WARN_AS_ERROR FAIL_ON_WARNINGS)
  endif()
  set(DOXYGEN_ALIASES "original=@par Original (C version)^^")
  if(DOXYGEN_DOT_FOUND)
    set(DOXYGEN_HAVE_DOT YES)
  endif()
  doxygen_add_docs(doc
    include src README.en.md ClaudeOutputDocument.en.md
    COMMENT "Generating the API documentation with Doxygen")
endif()
