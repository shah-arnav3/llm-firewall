cmake_minimum_required(VERSION 3.25)

project(llmfw_proxy
  VERSION 0.1.0
  DESCRIPTION "llm-firewall data plane: logging-only proxy"
  LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(LLMFW_BUILD_TESTS "Build GoogleTest unit tests" ON)
option(LLMFW_SANITIZE    "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
option(LLMFW_FUZZ        "Build the fuzz targets in fuzz/" OFF)

# Dependencies come from Homebrew (see README). vcpkg.json lists the same packages for a vcpkg build.
find_package(Boost 1.83 REQUIRED CONFIG COMPONENTS headers)  # Asio is header-only
find_package(OpenSSL 3.0 REQUIRED)
find_package(yaml-cpp CONFIG REQUIRED)
find_package(Protobuf CONFIG REQUIRED)
find_package(llhttp CONFIG REQUIRED)

add_library(llmfw_flags INTERFACE)
target_compile_options(llmfw_flags INTERFACE
  -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wnon-virtual-dtor
  $<$<CONFIG:Release>:-O2>)
target_compile_definitions(llmfw_flags INTERFACE
  BOOST_ASIO_NO_DEPRECATED
  OPENSSL_API_COMPAT=30000
  OPENSSL_NO_DEPRECATED)

if (LLMFW_SANITIZE)
  target_compile_options(llmfw_flags INTERFACE
    -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined)
  target_link_options(llmfw_flags INTERFACE -fsanitize=address,undefined)
  # Under ASan, protobuf's headers switch to a different default-instance layout,
  # which disagrees with the uninstrumented generated code and libprotobuf.
  target_compile_definitions(llmfw_flags INTERFACE PROTOBUF_MESSAGE_GLOBALS_TEMPORARY_OPTOUT)
endif()

# Generated protobuf code (shared contract with the Java collector)
set(LLMFW_PROTO_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../proto)
add_library(llmfw_proto STATIC)
protobuf_generate(
  TARGET llmfw_proto
  LANGUAGE cpp
  PROTOS ${LLMFW_PROTO_DIR}/capture.proto
  IMPORT_DIRS ${LLMFW_PROTO_DIR}
  PROTOC_OUT_DIR ${CMAKE_CURRENT_BINARY_DIR}/gen)
# SYSTEM keeps our warning flags out of generated code.
target_include_directories(llmfw_proto SYSTEM PUBLIC ${CMAKE_CURRENT_BINARY_DIR}/gen)
target_link_libraries(llmfw_proto PUBLIC protobuf::libprotobuf)

# The PAC template config/claude.pac is embedded in the core library; editing it re-runs configure.
set(LLMFW_PAC_SOURCE ${CMAKE_CURRENT_SOURCE_DIR}/../config/claude.pac)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${LLMFW_PAC_SOURCE})
file(READ ${LLMFW_PAC_SOURCE} LLMFW_PAC_TEMPLATE)
configure_file(cmake/pac_template.hpp.in ${CMAKE_CURRENT_BINARY_DIR}/gen-pac/llmfw/pac_template.hpp @ONLY)

# Core proxy library, linked by the tests
add_library(llmfw_core STATIC
  src/alpn.cpp
  src/blind_tunnel.cpp
  src/capture_builder.cpp
  src/capture_queue.cpp
  src/capture_sink.cpp
  src/cert_store.cpp
  src/client_classifier.cpp
  src/config.cpp
  src/connect_handler.cpp
  src/counters.cpp
  src/decrypted_relay.cpp
  src/fs_util.cpp
  src/host_scope.cpp
  src/http1_exchange_tracker.cpp
  src/http1_parser.cpp
  src/listener.cpp
  src/log.cpp
  src/metadata_logger.cpp
  src/openssl_ptr.cpp
  src/pac.cpp
  src/proxy_context.cpp
  src/random_id.cpp
  src/tls_breaker.cpp
  src/tls_client.cpp
  src/tls_server.cpp
  src/trust_verifier.cpp
  src/unix_socket_writer.cpp
  src/websocket.cpp
  src/websocket_tracker.cpp)
target_include_directories(llmfw_core
  PUBLIC  include
  PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/gen-pac)
# The version the proxy reports to the collector in its hello frame.
target_compile_definitions(llmfw_core PRIVATE LLMFW_VERSION="${PROJECT_VERSION}")
target_link_libraries(llmfw_core
  PUBLIC  llmfw_flags llmfw_proto Boost::headers OpenSSL::SSL OpenSSL::Crypto
          "$<LINK_LIBRARY:FRAMEWORK,Security>" "$<LINK_LIBRARY:FRAMEWORK,CoreFoundation>"
  PRIVATE yaml-cpp::yaml-cpp llhttp::llhttp)

add_executable(llmfw-proxy src/proxy_main.cpp)
target_link_libraries(llmfw-proxy PRIVATE llmfw_core)
target_compile_definitions(llmfw-proxy PRIVATE LLMFW_VERSION="${PROJECT_VERSION}")

# Setup library
add_library(llmfw_setup_core STATIC
  src/setup_ca.cpp
  src/setup_certs.cpp
  src/setup_install.cpp
  src/setup_keychain.cpp
  src/setup_leaf.cpp
  src/setup_paths.cpp
  src/setup_process.cpp
  src/setup_profile.cpp
  src/setup_x509.cpp)
target_include_directories(llmfw_setup_core PUBLIC include)
target_link_libraries(llmfw_setup_core PUBLIC llmfw_core PRIVATE yaml-cpp::yaml-cpp)

add_executable(llmfw-setup src/setup_main.cpp)
target_link_libraries(llmfw-setup PRIVATE llmfw_setup_core)
target_compile_definitions(llmfw-setup PRIVATE LLMFW_VERSION="${PROJECT_VERSION}")

if (LLMFW_BUILD_TESTS)
  enable_testing()
  find_package(GTest CONFIG REQUIRED)
  add_executable(llmfw-tests
    tests/test_blind_tunnel.cpp
    tests/test_capture_builder.cpp
    tests/test_capture_queue.cpp
    tests/test_capture_sink.cpp
    tests/test_cert_store.cpp
    tests/test_client_connection.cpp
    tests/test_client_classifier.cpp
    tests/test_config.cpp
    tests/test_connect_request.cpp
    tests/test_counters.cpp
    tests/test_decrypted_relay.cpp
    tests/test_decrypt_path.cpp
    tests/test_fs_util.cpp
    tests/test_host_scope.cpp
    tests/test_http1_exchange_tracker.cpp
    tests/test_http1_parser.cpp
    tests/test_metadata_logger.cpp
    tests/test_openssl_ptr.cpp
    tests/test_proxy_app.cpp
    tests/test_random_id.cpp
    tests/test_pac.cpp
    tests/test_setup_ca.cpp
    tests/test_setup_certs.cpp
    tests/test_setup_install.cpp
    tests/test_setup_keychain.cpp
    tests/test_setup_leaf.cpp
    tests/test_setup_paths.cpp
    tests/test_setup_profile.cpp
    tests/test_tls_breaker.cpp
    tests/test_tls_client.cpp
    tests/test_tls_server.cpp
    tests/test_trust_verifier.cpp
    tests/test_tunnel_registry.cpp
    tests/test_unix_socket_writer.cpp
    tests/test_websocket_frame.cpp
    tests/test_websocket_tracker.cpp)
  target_link_libraries(llmfw-tests PRIVATE llmfw_setup_core GTest::gtest_main)
  # The config and PAC tests read the committed files in config/.
  target_compile_definitions(llmfw-tests PRIVATE LLMFW_REPO_DIR="${CMAKE_CURRENT_SOURCE_DIR}/..")
  include(GoogleTest)
  gtest_discover_tests(llmfw-tests)

  # The real binary: usage, version, and the config-error exit code.
  add_test(NAME llmfw-proxy.help COMMAND llmfw-proxy --help)
  add_test(NAME llmfw-proxy.version COMMAND llmfw-proxy --version)
  set_tests_properties(llmfw-proxy.version PROPERTIES PASS_REGULAR_EXPRESSION "^llmfw-proxy ${PROJECT_VERSION}")
  add_test(NAME llmfw-proxy.bad-argument COMMAND llmfw-proxy --nope)
  add_test(NAME llmfw-proxy.missing-config COMMAND llmfw-proxy --config /nonexistent/llm-firewall.yaml)
  set_tests_properties(llmfw-proxy.bad-argument llmfw-proxy.missing-config PROPERTIES WILL_FAIL TRUE)

  # The real llmfw-setup, with a throwaway HOME so the tests never write to the real
  # ~/Library. The HOME is short (one per build tree) because the config's socket path
  # under it must stay within macOS's 103-byte limit.
  string(MD5 LLMFW_BUILD_HASH ${CMAKE_CURRENT_BINARY_DIR})
  string(SUBSTRING ${LLMFW_BUILD_HASH} 0 8 LLMFW_BUILD_HASH)
  set(LLMFW_FAKE_HOME /tmp/llmfw-home-${LLMFW_BUILD_HASH})
  set(LLMFW_REPO_CONFIG ${CMAKE_CURRENT_SOURCE_DIR}/../config/llm-firewall.yaml)
  add_test(NAME llmfw-setup.help COMMAND llmfw-setup --help)
  add_test(NAME llmfw-setup.version COMMAND llmfw-setup --version)
  set_tests_properties(llmfw-setup.version PROPERTIES PASS_REGULAR_EXPRESSION "^llmfw-setup ${PROJECT_VERSION}")
  add_test(NAME llmfw-setup.bad-command COMMAND llmfw-setup nope)
  add_test(NAME llmfw-setup.missing-config COMMAND llmfw-setup profile --config /nonexistent/llm-firewall.yaml)
  # trust and untrust change the real Keychain, so only their refusals are tested.
  add_test(NAME llmfw-setup.trust-missing-config COMMAND llmfw-setup trust --config /nonexistent/llm-firewall.yaml)
  add_test(NAME llmfw-setup.untrust-bad-argument COMMAND llmfw-setup untrust --all)
  # install changes the real Keychain and launchd too, so only refusals that stop in
  # its preflight, before any change, are tested here.
  add_test(NAME llmfw-setup.install-bad-argument COMMAND llmfw-setup install --all)
  add_test(NAME llmfw-setup.install-missing-build COMMAND llmfw-setup install --repo /nonexistent)
  add_test(NAME llmfw-setup.uninstall-bad-argument COMMAND llmfw-setup uninstall --everything)
  set_tests_properties(llmfw-setup.bad-command llmfw-setup.missing-config
                       llmfw-setup.trust-missing-config llmfw-setup.untrust-bad-argument
                       llmfw-setup.install-bad-argument llmfw-setup.install-missing-build
                       llmfw-setup.uninstall-bad-argument
    PROPERTIES WILL_FAIL TRUE ENVIRONMENT "HOME=${LLMFW_FAKE_HOME}")
  # Without a manifest there is nothing to undo, so this never reaches the Keychain or launchd.
  add_test(NAME llmfw-setup.uninstall-nothing-installed COMMAND llmfw-setup uninstall)
  set_tests_properties(llmfw-setup.uninstall-nothing-installed PROPERTIES
    ENVIRONMENT "HOME=${LLMFW_FAKE_HOME}" PASS_REGULAR_EXPRESSION "Nothing to uninstall")
  # Read-only: launchctl print and the keychain list.
  add_test(NAME llmfw-setup.status-not-installed COMMAND llmfw-setup status)
  set_tests_properties(llmfw-setup.status-not-installed PROPERTIES
    ENVIRONMENT "HOME=${LLMFW_FAKE_HOME}" PASS_REGULAR_EXPRESSION "Installed: +no")
  add_test(NAME llmfw-setup.status-bad-argument COMMAND llmfw-setup status --verbose)
  set_tests_properties(llmfw-setup.status-bad-argument PROPERTIES WILL_FAIL TRUE)
  set(LLMFW_FAKE_PROFILE ${CMAKE_CURRENT_BINARY_DIR}/test-profile.mobileconfig)
  add_test(NAME llmfw-setup.profile
    COMMAND llmfw-setup profile --config ${LLMFW_REPO_CONFIG} --output ${LLMFW_FAKE_PROFILE})
  set_tests_properties(llmfw-setup.profile PROPERTIES
    ENVIRONMENT "HOME=${LLMFW_FAKE_HOME}"
    PASS_REGULAR_EXPRESSION "egressProxyPacUrl to http://127.0.0.1:18443/proxy.pac"
    FIXTURES_SETUP written-profile)
  add_test(NAME llmfw-setup.profile-is-valid COMMAND /usr/bin/plutil -lint ${LLMFW_FAKE_PROFILE})
  set_tests_properties(llmfw-setup.profile-is-valid PROPERTIES FIXTURES_REQUIRED written-profile)
  add_test(NAME llmfw-setup.profile-default-location COMMAND llmfw-setup profile --config ${LLMFW_REPO_CONFIG})
  set_tests_properties(llmfw-setup.profile-default-location PROPERTIES
    ENVIRONMENT "HOME=${LLMFW_FAKE_HOME}"
    PASS_REGULAR_EXPRESSION "Wrote ${LLMFW_FAKE_HOME}/Library/Application Support/llm-firewall/llm-firewall-claude-proxy.mobileconfig")
  add_test(NAME llmfw-setup.profile-bad-scope
    COMMAND llmfw-setup profile --config ${LLMFW_REPO_CONFIG} --output ${LLMFW_FAKE_PROFILE} --scope everyone)
  set_tests_properties(llmfw-setup.profile-bad-scope PROPERTIES WILL_FAIL TRUE)

  # llmfw-setup certs in the throwaway HOME: start from no certificates, create them,
  # then check the files and that a second run without --force refuses.
  set(LLMFW_FAKE_CERTS "${LLMFW_FAKE_HOME}/Library/Application Support/llm-firewall/certs")
  add_test(NAME llmfw-setup.certs-clean COMMAND ${CMAKE_COMMAND} -E rm -rf ${LLMFW_FAKE_CERTS})
  set_tests_properties(llmfw-setup.certs-clean PROPERTIES FIXTURES_SETUP no-certs)
  add_test(NAME llmfw-setup.certs COMMAND llmfw-setup certs --config ${LLMFW_REPO_CONFIG})
  set_tests_properties(llmfw-setup.certs PROPERTIES
    ENVIRONMENT "HOME=${LLMFW_FAKE_HOME}"
    PASS_REGULAR_EXPRESSION "SHA-256 fingerprint: [0-9a-f]+"
    FIXTURES_REQUIRED no-certs
    FIXTURES_SETUP written-certs)
  add_test(NAME llmfw-setup.certs-refuses-existing COMMAND llmfw-setup certs --config ${LLMFW_REPO_CONFIG})
  set_tests_properties(llmfw-setup.certs-refuses-existing PROPERTIES
    ENVIRONMENT "HOME=${LLMFW_FAKE_HOME}"
    WILL_FAIL TRUE
    FIXTURES_REQUIRED written-certs)
  # macOS's own SSL policy, with the new CA as the only root. Nothing is trusted in the Keychain.
  add_test(NAME llmfw-setup.certs-verify
    COMMAND /usr/bin/security verify-cert -q -c ${LLMFW_FAKE_CERTS}/leaf.pem -r ${LLMFW_FAKE_CERTS}/ca.pem
            -p ssl -s api.anthropic.com)
  add_test(NAME llmfw-setup.certs-key-mode COMMAND /usr/bin/stat -f %Lp ${LLMFW_FAKE_CERTS}/leaf.key)
  set_tests_properties(llmfw-setup.certs-key-mode PROPERTIES PASS_REGULAR_EXPRESSION "^600")
  set_tests_properties(llmfw-setup.certs-verify llmfw-setup.certs-key-mode PROPERTIES FIXTURES_REQUIRED written-certs)
  # Replacing the files while the checks above read them would race, so this runs last.
  add_test(NAME llmfw-setup.certs-force COMMAND llmfw-setup certs --config ${LLMFW_REPO_CONFIG} --force)
  set_tests_properties(llmfw-setup.certs-force PROPERTIES
    ENVIRONMENT "HOME=${LLMFW_FAKE_HOME}"
    PASS_REGULAR_EXPRESSION "SHA-256 fingerprint: [0-9a-f]+"
    FIXTURES_REQUIRED written-certs
    DEPENDS "llmfw-setup.certs-refuses-existing;llmfw-setup.certs-verify;llmfw-setup.certs-key-mode")
endif()

# Fuzz targets. With a clang that has libFuzzer (Homebrew's LLVM) they are
# coverage-guided. Apple clang lacks it, so fuzz/standalone_driver.cpp replays the
# corpus and runs random mutations instead. Combine with LLMFW_SANITIZE so memory
# errors stop a run. Each target also runs as a short ctest over its seed corpus.
if (LLMFW_FUZZ)
  include(CheckCXXSourceCompiles)
  set(CMAKE_REQUIRED_LINK_OPTIONS -fsanitize=fuzzer)
  check_cxx_source_compiles([[
    #include <cstddef>
    #include <cstdint>
    extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t*, std::size_t) { return 0; }
  ]] LLMFW_HAVE_LIBFUZZER)
  unset(CMAKE_REQUIRED_LINK_OPTIONS)
  if (LLMFW_HAVE_LIBFUZZER)
    target_compile_options(llmfw_core PRIVATE -fsanitize=fuzzer-no-link)
  endif()
  set(LLMFW_FUZZ_RUNS 20000 CACHE STRING "Mutations each fuzz ctest runs")
  foreach (target fuzz_http1_request fuzz_http1_response fuzz_proxy_request fuzz_websocket_frames)
    add_executable(${target} fuzz/${target}.cpp)
    target_link_libraries(${target} PRIVATE llmfw_core)
    if (LLMFW_HAVE_LIBFUZZER)
      target_compile_options(${target} PRIVATE -fsanitize=fuzzer)
      target_link_options(${target} PRIVATE -fsanitize=fuzzer)
    else()
      target_sources(${target} PRIVATE fuzz/standalone_driver.cpp)
    endif()
    if (LLMFW_BUILD_TESTS)
      # libFuzzer adds the inputs it finds to the first directory, so that one is in
      # the build tree and the committed seeds stay unchanged.
      set(found ${CMAKE_CURRENT_BINARY_DIR}/fuzz-found/${target})
      file(MAKE_DIRECTORY ${found})
      add_test(NAME fuzz.${target}
        COMMAND ${target} -runs=${LLMFW_FUZZ_RUNS} -seed=1 ${found} ${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus/${target})
    endif()
  endforeach()
endif()
