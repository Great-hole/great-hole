foreach(suffix "" "-asan")
  if(suffix STREQUAL "-asan" AND SKIP_ASAN)
    continue()
  endif()
  if(suffix STREQUAL "" AND SKIP_NON_ASAN)
    continue()
  endif()

  set(target_nodes "great-hole-core-nodes${suffix}")

  set(node_sources
    EndpointNode.cpp
    Filter.cpp
    PacketOperatorNode.cpp
  )

  add_library(${target_nodes} STATIC ${node_sources})

  target_include_directories(${target_nodes} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

  target_link_libraries(${target_nodes} PUBLIC
    Boost::log
    Microsoft.GSL::GSL
    omni-fiber${suffix}
    great-hole-interface${suffix}
    great-hole-core-pipeline${suffix}
    great-hole-core-endpoints${suffix}
  )

  if(suffix STREQUAL "-asan")
    target_compile_options(${target_nodes} PRIVATE -fsanitize=address)
    target_link_options(${target_nodes} PRIVATE -fsanitize=address)
  endif()
endforeach()

if(BUILD_TESTING)
  add_subdirectory(tests)
endif()

add_subdirectory(fec)
