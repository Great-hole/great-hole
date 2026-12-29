include(GoogleTest)

add_executable(fec_codec_test TestFecCodec.cpp)
target_link_libraries(fec_codec_test PRIVATE great-hole-core-nodes-fec-asan GTest::gtest_main)
target_compile_options(fec_codec_test PRIVATE -fsanitize=address)
target_link_options(fec_codec_test PRIVATE -fsanitize=address)
gtest_discover_tests(fec_codec_test)

add_executable(fec_pipeline_graph_test TestFecPipelineGraph.cpp)
target_link_libraries(fec_pipeline_graph_test PRIVATE great-hole-core-nodes-fec-asan omni-timetravel-asan GTest::gtest)
target_compile_options(fec_pipeline_graph_test PRIVATE -fsanitize=address)
target_link_options(fec_pipeline_graph_test PRIVATE -fsanitize=address)
gtest_discover_tests(fec_pipeline_graph_test DISCOVERY_MODE PRE_TEST)
