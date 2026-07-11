cmake_minimum_required(VERSION 3.16)
project(PacketAnalyzer VERSION 2.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Headers
include_directories(${CMAKE_SOURCE_DIR}/include)

# ============================================================================
# Common core sources (used by all targets)
# ============================================================================
set(CORE_SOURCES
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/types.cpp
)

set(MT_SOURCES
    src/fast_path.cpp
    src/load_balancer.cpp
    src/connection_tracker.cpp
    src/rule_manager.cpp
    src/web_dashboard.cpp
)

# ============================================================================
# 1. Single-threaded version (simple, best for learning)
# ============================================================================
add_executable(dpi_simple
    src/main_simple.cpp
    ${CORE_SOURCES}
)

# ============================================================================
# 2. Self-contained multi-threaded version (no extra deps, recommended)
# ============================================================================
add_executable(dpi_mt
    src/dpi_mt.cpp
    ${CORE_SOURCES}
    ${MT_SOURCES}
)
target_link_libraries(dpi_mt PRIVATE Threads::Threads)

# ============================================================================
# 3. Modular multi-threaded version (full DPIEngine, JSON, throttle, rules)
# ============================================================================
add_executable(dpi_full
    src/main_dpi.cpp
    src/dpi_engine.cpp
    ${CORE_SOURCES}
    ${MT_SOURCES}
)
target_link_libraries(dpi_full PRIVATE Threads::Threads)

# ============================================================================
# 4. Unit tests
# ============================================================================
add_executable(test_core
    tests/test_core.cpp
    src/types.cpp
    src/sni_extractor.cpp
)

# ============================================================================
# Custom target: run tests
# ============================================================================
add_custom_target(check
    COMMAND test_core
    DEPENDS test_core
)
