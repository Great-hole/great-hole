foreach(suffix "" "-asan")
  if(suffix STREQUAL "-asan" AND SKIP_ASAN)
    continue()
  endif()
  if(suffix STREQUAL "" AND SKIP_NON_ASAN)
    continue()
  endif()

  set(target_fec "great-hole-core-nodes-fec${suffix}")

  set(fec_sources
    AdaptiveOverhead.cpp
    FecNodes.cpp
    FecSession.cpp
    LossSimulator.cpp
    RS256.cpp
    RsDecoder.cpp
    RsEncoder.cpp
  )

  add_library(${target_fec} STATIC ${fec_sources})

  target_include_directories(${target_fec} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

  target_link_libraries(${target_fec} PUBLIC
    Microsoft.GSL::GSL
    great-hole-core-nodes${suffix}
  )

  if(suffix STREQUAL "-asan")
    target_compile_options(${target_fec} PRIVATE -fsanitize=address)
    target_link_options(${target_fec} PRIVATE -fsanitize=address)
  endif()
endforeach()

if(BUILD_TESTING)
  add_subdirectory(tests)
endif()
