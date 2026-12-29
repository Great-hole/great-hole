# src/init.lua custom command
set(INIT_LUA_SRC ${CMAKE_CURRENT_SOURCE_DIR}/init.lua)
set(INIT_LUA_OBJ ${CMAKE_CURRENT_BINARY_DIR}/init.lua.bin.o)

add_custom_command(
  OUTPUT ${INIT_LUA_OBJ}
  COMMAND ${CMAKE_LINKER} -r -o ${INIT_LUA_OBJ} -z noexecstack --format=binary init.lua
  COMMAND ${CMAKE_OBJCOPY} --rename-section .data=.rodata,alloc,load,readonly,data,contents ${INIT_LUA_OBJ}
  DEPENDS ${INIT_LUA_SRC}
  WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
)

foreach(suffix "" "-asan")
  if(suffix STREQUAL "-asan" AND SKIP_ASAN)
    continue()
  endif()
  if(suffix STREQUAL "" AND SKIP_NON_ASAN)
    continue()
  endif()

  set(target_lib "great-hole-lua${suffix}")
  set(target_exe "great-hole${suffix}")

  add_library(${target_lib} STATIC
    ${INIT_LUA_OBJ}
    LuaEngine.cpp
    LuaInterface.cpp
    LuaLib.cpp
    LuaLibEndpoint.cpp
    LuaLibFec.cpp
    LuaLibFilter.cpp
    LuaLibPipelineGraph.cpp
    LuaLibUdp.cpp
    LuaLibUdpDynMux.cpp
    LuaLibUdpMux.cpp
    LuaLibTunSplitIp.cpp
    LuaLibVpnServer.cpp
  )

  target_include_directories(${target_lib} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

  target_link_libraries(${target_lib} PUBLIC
    Boost::log
    Boost::thread
    PkgConfig::LUA
    omni-fiber${suffix}
    omni-resolver${suffix}
    great-hole-core-endpoints${suffix}
    great-hole-core-nodes${suffix}
    great-hole-core-nodes-fec${suffix}
    great-hole-application${suffix}
  )

  add_executable(${target_exe} main.cpp)

  target_link_libraries(${target_exe} PRIVATE
    ${target_lib}
    Boost::program_options
    Boost::filesystem
  )

  if(suffix STREQUAL "-asan")
    target_compile_options(${target_lib} PRIVATE -fsanitize=address)
    target_link_options(${target_lib} PRIVATE -fsanitize=address)
    target_compile_options(${target_exe} PRIVATE -fsanitize=address)
    target_link_options(${target_exe} PRIVATE -fsanitize=address)
  endif()

  include(GNUInstallDirs)
  install(TARGETS ${target_exe} RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endforeach()

if(BUILD_TESTING)
  add_subdirectory(tests)
endif()
