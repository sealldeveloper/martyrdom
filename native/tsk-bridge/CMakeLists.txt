cmake_minimum_required(VERSION 3.20)
project(martyrdom_tsk_bridge LANGUAGES CXX)

set(MARTYRDOM_VENDOR_PREFIX "${CMAKE_CURRENT_SOURCE_DIR}/vendor/prefix" CACHE PATH
    "Private prefix produced by vendor/build.sh")
option(MARTYRDOM_REQUIRE_NATIVE_BACKEND
       "Fail configuration rather than build the capability-disabled bridge" OFF)

add_library(martyrdom_tsk_bridge SHARED src/bridge.cpp)
target_compile_features(martyrdom_tsk_bridge PRIVATE cxx_std_17)
target_include_directories(martyrdom_tsk_bridge PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/../../crates/martyrdom-tsk-worker/include")
set_target_properties(martyrdom_tsk_bridge PROPERTIES
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN YES
  BUILD_RPATH "${MARTYRDOM_VENDOR_PREFIX}/lib"
  INSTALL_RPATH "$ORIGIN")

find_path(MARTYRDOM_TSK_INCLUDE_DIR NAMES tsk/libtsk.h
  PATHS "${MARTYRDOM_VENDOR_PREFIX}/include" NO_DEFAULT_PATH)
find_library(MARTYRDOM_TSK_LIBRARY NAMES tsk
  PATHS "${MARTYRDOM_VENDOR_PREFIX}/lib" NO_DEFAULT_PATH)
find_path(MARTYRDOM_LIBBDE_INCLUDE_DIR NAMES libbde.h
  PATHS "${MARTYRDOM_VENDOR_PREFIX}/include" NO_DEFAULT_PATH)
find_library(MARTYRDOM_LIBBDE_LIBRARY NAMES bde libbde
  PATHS "${MARTYRDOM_VENDOR_PREFIX}/lib" NO_DEFAULT_PATH)
find_path(MARTYRDOM_JSON_INCLUDE_DIR NAMES nlohmann/json.hpp
  PATHS "${MARTYRDOM_VENDOR_PREFIX}/include" NO_DEFAULT_PATH)

if(MARTYRDOM_TSK_INCLUDE_DIR AND MARTYRDOM_TSK_LIBRARY AND
   MARTYRDOM_LIBBDE_INCLUDE_DIR AND MARTYRDOM_LIBBDE_LIBRARY AND
   MARTYRDOM_JSON_INCLUDE_DIR)
  find_package(OpenSSL REQUIRED COMPONENTS Crypto)
  target_compile_definitions(martyrdom_tsk_bridge PRIVATE MARTYRDOM_HAVE_NATIVE_BACKEND=1)
  target_include_directories(martyrdom_tsk_bridge PRIVATE
    "${MARTYRDOM_TSK_INCLUDE_DIR}"
    "${MARTYRDOM_LIBBDE_INCLUDE_DIR}"
    "${MARTYRDOM_JSON_INCLUDE_DIR}")
  target_link_libraries(martyrdom_tsk_bridge PRIVATE
    "${MARTYRDOM_TSK_LIBRARY}" "${MARTYRDOM_LIBBDE_LIBRARY}" OpenSSL::Crypto)
  message(STATUS "Building validated vendored read-only TSK/libbde bridge")
else()
  if(MARTYRDOM_REQUIRE_NATIVE_BACKEND)
    message(FATAL_ERROR "Vendored TSK/libbde prefix is incomplete; run vendor/build.sh")
  endif()
  message(WARNING "Building capability-disabled bridge; run vendor/build.sh to enable the backend")
endif()

enable_testing()
add_executable(martyrdom_tsk_bridge_test tests/bridge_test.cpp)
target_compile_features(martyrdom_tsk_bridge_test PRIVATE cxx_std_17)
# This executable uses assert for both checks and test API calls. Preserve them
# in Release builds so NDEBUG cannot skip setup and silently disable validation.
if(MSVC)
  target_compile_options(martyrdom_tsk_bridge_test PRIVATE /UNDEBUG)
else()
  target_compile_options(martyrdom_tsk_bridge_test PRIVATE -UNDEBUG)
endif()
target_include_directories(martyrdom_tsk_bridge_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/../../crates/martyrdom-tsk-worker/include")
target_link_libraries(martyrdom_tsk_bridge_test PRIVATE martyrdom_tsk_bridge)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  # With CMAKE_SKIP_RPATH=ON, ld still needs a link-time-only search path for
  # the bridge's private shared dependencies. This does not embed a build RPATH.
  target_link_options(martyrdom_tsk_bridge_test PRIVATE
    "LINKER:-rpath-link,${MARTYRDOM_VENDOR_PREFIX}/lib")
endif()
add_test(NAME bridge_capability_gate COMMAND martyrdom_tsk_bridge_test)
