# CMake generated Testfile for 
# Source directory: /home/udozer/test_try_auth_with_windsurf
# Build directory: /home/udozer/test_try_auth_with_windsurf/build_tests
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
add_test([=[auth_service_tests]=] "/home/udozer/test_try_auth_with_windsurf/build_tests/auth_service_tests")
set_tests_properties([=[auth_service_tests]=] PROPERTIES  _BACKTRACE_TRIPLES "/home/udozer/test_try_auth_with_windsurf/CMakeLists.txt;121;add_test;/home/udozer/test_try_auth_with_windsurf/CMakeLists.txt;0;")
subdirs("_deps/googletest-build")
