include(GoogleTest)

add_executable(pipeline_test TestPipeline.cpp)
target_link_libraries(pipeline_test PRIVATE great-hole-core-pipeline-asan GTest::gtest_main)
target_compile_options(pipeline_test PRIVATE -fsanitize=address)
target_link_options(pipeline_test PRIVATE -fsanitize=address)
gtest_discover_tests(pipeline_test)
