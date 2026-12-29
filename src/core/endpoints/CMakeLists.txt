if(WIN32)
  add_subdirectory(windows)
endif()

foreach(suffix "" "-asan")
  if(suffix STREQUAL "-asan" AND SKIP_ASAN)
    continue()
  endif()
  if(suffix STREQUAL "" AND SKIP_NON_ASAN)
    continue()
  endif()

  set(target_endpoints "great-hole-core-endpoints${suffix}")

  set(endpoint_sources
    BackoffTimer.cpp
    Endpoint.cpp
    EndpointUdp.cpp
    EndpointUdpMux.cpp
    EndpointUdpDynMux.cpp
  )

  if(WIN32)
    list(APPEND endpoint_sources
      windows/EndpointWinDivert.cpp
      windows/PcapNgWriter.cpp
    )
  else()
    list(APPEND endpoint_sources
      EndpointTun.cpp
      EndpointTunSplitIp.cpp
    )
  endif()

  add_library(${target_endpoints} STATIC ${endpoint_sources})

  target_include_directories(${target_endpoints} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
  if(WIN32)
    target_include_directories(${target_endpoints} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/windows)
  endif()

  target_link_libraries(${target_endpoints} PUBLIC
    Boost::log
    Boost::thread
    omni-base${suffix}
    omni-fiber${suffix}
    omni-resolver${suffix}
  )

  if(WIN32)
    target_link_libraries(${target_endpoints} PUBLIC windivert_lib)
  endif()

  if(suffix STREQUAL "-asan")
    target_compile_options(${target_endpoints} PRIVATE -fsanitize=address)
    target_link_options(${target_endpoints} PRIVATE -fsanitize=address)
  endif()
endforeach()

if(BUILD_TESTING)
  add_subdirectory(tests)
endif()
