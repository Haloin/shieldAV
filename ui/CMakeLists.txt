cmake_minimum_required(VERSION 3.22)
project(ShieldAV VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

# ── Qt ────────────────────────────────────────────────────────────────────────
find_package(Qt6 REQUIRED COMPONENTS
    Core Widgets Network Charts
)

# ── Sources ───────────────────────────────────────────────────────────────────
set(SOURCES
    src/main.cpp
    src/mainwindow.cpp
    src/dashboardpage.cpp
    src/scannerpage.cpp
    src/quarantinepage.cpp
    src/settingspage.cpp
    src/ipcbridge.cpp
    src/sidebar.cpp
    src/trayicon.cpp
)

set(HEADERS
    src/mainwindow.h
    src/dashboardpage.h
    src/scannerpage.h
    src/quarantinepage.h
    src/settingspage.h
    src/ipcbridge.h
    src/sidebar.h
    src/trayicon.h
    src/types.h
)

set(RESOURCES
    resources/resources.qrc
    resources/shieldav.rc
)

# ── Executable ────────────────────────────────────────────────────────────────
qt_add_executable(ShieldAV
    ${SOURCES}
    ${HEADERS}
    ${RESOURCES}
)

target_link_libraries(ShieldAV PRIVATE
    Qt6::Core
    Qt6::Widgets
    Qt6::Network
    Qt6::Charts
)

# Windows: set app icon + hide console window in Release
if(WIN32)
    set_target_properties(ShieldAV PROPERTIES
        WIN32_EXECUTABLE ON
    )
endif()

# ── Install ───────────────────────────────────────────────────────────────────
install(TARGETS ShieldAV
    RUNTIME DESTINATION bin
)
