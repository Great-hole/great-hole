include(GoogleTest)

add_executable(policy_engine_test
  TestFlowTracker.cpp
  TestPolicyRegistry.cpp
  TestPolicySelector.cpp
  TestProcessTreeTracker.cpp
)
target_link_libraries(policy_engine_test PRIVATE
  great-hole-windows-policy-asan
  great-hole-application-asan
  great-hole-core-endpoints-asan
  GTest::gtest
)
target_compile_options(policy_engine_test PRIVATE -fsanitize=address)
target_link_options(policy_engine_test PRIVATE -fsanitize=address)

# Copy our fake WinDivert.dll to the test directory post-build
add_custom_command(TARGET policy_engine_test POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "$<TARGET_FILE:fake_windivert>"
    "$<TARGET_FILE_DIR:policy_engine_test>/WinDivert.dll"
)

gtest_discover_tests(policy_engine_test DISCOVERY_MODE PRE_TEST)
