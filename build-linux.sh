#!/bin/bash

set -e

[ ! -L build ] && ln -s build-clang-debug build

cmake --workflow --preset clang-debug
cmake --workflow --preset gcc-14-debug
cmake --workflow --preset gcc-snapshot-debug
