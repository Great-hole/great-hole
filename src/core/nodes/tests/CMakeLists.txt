include(GoogleTest)

add_executable(pipeline_graph_test TestPipelineGraph.cpp)
target_link_libraries(pipeline_graph_test PRIVATE great-hole-core-nodes-asan GTest::gtest_main)
target_compile_options(pipeline_graph_test PRIVATE -fsanitize=address)
target_link_options(pipeline_graph_test PRIVATE -fsanitize=address)
gtest_discover_tests(pipeline_graph_test)

add_executable(packet_operator_test TestPacketOperator.cpp)
target_link_libraries(packet_operator_test PRIVATE great-hole-core-nodes-asan GTest::gtest_main)
target_compile_options(packet_operator_test PRIVATE -fsanitize=address)
target_link_options(packet_operator_test PRIVATE -fsanitize=address)
gtest_discover_tests(packet_operator_test)
