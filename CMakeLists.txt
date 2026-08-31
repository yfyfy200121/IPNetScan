cmake_minimum_required(VERSION 3.16)
project(IPNetScan VERSION 1.4.2 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

find_package(QT NAMES Qt6 Qt5 REQUIRED COMPONENTS Core Widgets Network)
find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Core Widgets Network)
message(STATUS "Using Qt${QT_VERSION_MAJOR} (${Qt${QT_VERSION_MAJOR}_DIR})")

# ---------------------------------------------------------------------------
# netscan_core : 扫描核心静态库（GUI 与 CLI 共用，CLI 不依赖 Widgets）
# ---------------------------------------------------------------------------
add_library(netscan_core STATIC
    src/core/SubnetUtils.cpp
    src/core/PingTask.cpp
    src/core/ArpCache.cpp
    src/core/MacVendor.cpp
    src/core/NetbiosProbe.cpp
    src/core/SnmpArp.cpp
    src/core/ScanEngine.cpp
    src/core/RemarkStore.cpp
    src/core/Ipv6Discovery.cpp
    resources/resources.qrc
)
target_include_directories(netscan_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(netscan_core PUBLIC
    Qt${QT_VERSION_MAJOR}::Core
    Qt${QT_VERSION_MAJOR}::Network
)
if(WIN32)
    target_link_libraries(netscan_core PUBLIC iphlpapi ws2_32)
endif()

# ---------------------------------------------------------------------------
# IPNetScan : GUI（WIN32 子系统，不弹控制台）
# ---------------------------------------------------------------------------
add_executable(IPNetScan WIN32
    src/main.cpp
    src/ui/MainWindow.cpp
    src/ui/HostTableModel.cpp
    src/ui/IpGridWidget.cpp
)
target_link_libraries(IPNetScan PRIVATE netscan_core Qt${QT_VERSION_MAJOR}::Widgets)

# ---------------------------------------------------------------------------
# netscan-cli : 控制台工具（自动化/远程运维场景）
# ---------------------------------------------------------------------------
add_executable(netscan-cli
    src/cli_main.cpp
)
target_link_libraries(netscan-cli PRIVATE netscan_core)

install(TARGETS IPNetScan netscan-cli RUNTIME DESTINATION bin)
