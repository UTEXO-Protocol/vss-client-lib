cmake_minimum_required(VERSION 3.25)

find_package(cmake-bare REQUIRED PATHS node_modules/cmake-bare)

# Google Play needs 16 KB pages. The NDK reads this in project().
set(ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES ON)
project(vss_client C)

if(DEFINED ENV{VSS_ADDON_LIB})
  set(VSS_ADDON_LIB "$ENV{VSS_ADDON_LIB}")
else()
  set(VSS_ADDON_LIB "${CMAKE_CURRENT_LIST_DIR}/../../target/release/libvss_client_js.a")
endif()

add_library(vss_client_js STATIC IMPORTED)
set_target_properties(vss_client_js PROPERTIES IMPORTED_LOCATION "${VSS_ADDON_LIB}")

add_bare_module(vss_client SOURCES empty.c)

target_link_libraries(${vss_client} PRIVATE "$<LINK_LIBRARY:WHOLE_ARCHIVE,vss_client_js>")

if(APPLE)
  target_link_libraries(${vss_client} PRIVATE "-framework Security" "-framework CoreFoundation" "-framework SystemConfiguration")
elseif(ANDROID)
  target_link_libraries(${vss_client} PRIVATE dl m)
elseif(UNIX)
  target_link_libraries(${vss_client} PRIVATE pthread dl m)
endif()
