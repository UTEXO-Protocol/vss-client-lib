cmake_minimum_required(VERSION 3.25)

find_package(cmake-bare REQUIRED PATHS node_modules/cmake-bare)

project(vss_bare C)

if(DEFINED ENV{RGB_VSS_LIB})
  set(RGB_VSS_LIB "$ENV{RGB_VSS_LIB}")
else()
  set(RGB_VSS_LIB "${CMAKE_CURRENT_LIST_DIR}/../../target/release/librgb_vss.a")
endif()

add_bare_module(vss_bare)

target_sources(${vss_bare} PRIVATE binding.c)
target_include_directories(${vss_bare} PRIVATE ../native/include)
target_link_libraries(${vss_bare} PRIVATE ${RGB_VSS_LIB})

if(APPLE)
  target_link_libraries(${vss_bare} PRIVATE "-framework Security" "-framework CoreFoundation" "-framework SystemConfiguration")
elseif(ANDROID)
  target_link_libraries(${vss_bare} PRIVATE dl m)
elseif(UNIX)
  target_link_libraries(${vss_bare} PRIVATE pthread dl m)
endif()
