# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

cmake_minimum_required(VERSION 3.22)

project(qvpnsmgr VERSION 0.1.0 LANGUAGES CXX)

# C++20 standard and Qt MOC configuration
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

# Required external dependencies
find_package(Qt6 REQUIRED COMPONENTS Widgets Network LinguistTools)
find_package(OpenSSL REQUIRED)

# Application target and source files
qt_add_executable(qvpnsmgr
    src/main.cpp
    src/SoftEtherErrorTable.h
    src/SoftEtherHubOptionTable.h


    # Core layer
    src/core/ServerProfile.h
    src/core/ServerProfile.cpp
    src/core/SoftEtherRpcClient.h
    src/core/SoftEtherRpcClient.cpp
    src/core/SoftEtherTypes.h

    # UI layer
    src/ui/MainWindow.h
    src/ui/MainWindow.cpp
    src/ui/ConfigFileDialog.h
    src/ui/ConfigFileDialog.cpp
    src/ui/HubManageDialog.h
    src/ui/HubManageDialog.cpp
    src/ui/LocalBridgeDialog.h
    src/ui/LocalBridgeDialog.cpp
    src/ui/ProfileDialog.h
    src/ui/ProfileDialog.cpp
    src/ui/ProtocolSettingsDialog.h
    src/ui/ProtocolSettingsDialog.cpp
    src/ui/ServerCertAndDdnsDialog.h
    src/ui/ServerCertAndDdnsDialog.cpp
    src/ui/L3SwitchDialog.h
    src/ui/L3SwitchDialog.cpp
    src/ui/ClusterAndSyslogDialog.h
    src/ui/ClusterAndSyslogDialog.cpp
    src/ui/LogViewerDialog.h
    src/ui/LogViewerDialog.cpp
)

target_include_directories(qvpnsmgr PRIVATE src)

target_link_libraries(qvpnsmgr PRIVATE
    Qt6::Widgets
    Qt6::Network
    OpenSSL::Crypto
)

# Internationalization (Qt Linguist)
qt_add_translations(qvpnsmgr
    TS_FILES translations/qvpnsmgr_ja.ts
    RESOURCE_PREFIX "/i18n"
)
