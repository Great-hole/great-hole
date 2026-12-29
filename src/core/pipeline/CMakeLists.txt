foreach(suffix "" "-asan")
  if(suffix STREQUAL "-asan" AND SKIP_ASAN)
    continue()
  endif()
  if(suffix STREQUAL "" AND SKIP_NON_ASAN)
    continue()
  endif()

  set(target_pipeline "great-hole-core-pipeline${suffix}")

  add_library(${target_pipeline} STATIC
    PipelineGraph.cpp
  )

  target_include_directories(${target_pipeline} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

  target_link_libraries(${target_pipeline} PUBLIC
    Boost::log
    omni-base${suffix}
    omni-fiber${suffix}
    great-hole-interface${suffix}
  )

  if(suffix STREQUAL "-asan")
    target_compile_options(${target_pipeline} PRIVATE -fsanitize=address)
    target_link_options(${target_pipeline} PRIVATE -fsanitize=address)
  endif()
endforeach()

if(BUILD_TESTING)
  add_subdirectory(tests)
endif()
