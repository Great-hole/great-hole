include(GoogleTest)

add_executable(base_test TestBlockingCall.cpp TestServiceBase.cpp TestRpcServiceBase.cpp TestCancel.cpp TestStateMachine.cpp)
target_link_libraries(base_test PRIVATE omni-fiber-asan omni-base-asan GTest::gtest_main)
target_compile_options(base_test PRIVATE -fsanitize=address)
target_link_options(base_test PRIVATE -fsanitize=address)
gtest_discover_tests(base_test)

add_executable(packet_builder_test TestPacketBuilder.cpp)
target_link_libraries(packet_builder_test PRIVATE omni-base-asan GTest::gtest_main)
target_compile_options(packet_builder_test PRIVATE -fsanitize=address)
target_link_options(packet_builder_test PRIVATE -fsanitize=address)
gtest_discover_tests(packet_builder_test)
