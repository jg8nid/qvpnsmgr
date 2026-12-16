# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

cmake_minimum_required(VERSION 3.22)

project(qvpnsmgr
    VERSION 1.0.0
    LANGUAGES CXX
)

set(QVPNSMGR_VERSION_SUFFIX "-rc.6")

# C++20 standard, FHS path variables, and Qt MOC configuration
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

include(GNUInstallDirs)

# External dependencies
find_package(Qt6 6.2 REQUIRED COMPONENTS Widgets Network LinguistTools)
find_package(OpenSSL REQUIRED)
option(QVPNSMGR_WITH_QTKEYCHAIN "Use QtKeychain for administrator passwords when available" ON)
if(QVPNSMGR_WITH_QTKEYCHAIN)
    find_package(Qt6Keychain QUIET)
endif()

if(COMMAND qt_standard_project_setup)
    qt_standard_project_setup()
endif()

# Application target and sources
qt_add_executable(qvpnsmgr
    src/main.cpp

    # Include translation tables in the source list scanned by lupdate.
    src/SoftEtherErrorTable.h
    src/SoftEtherHubOptionTable.h

    # Core layer
    src/core/TranslationPaths.h
    src/core/PasswordStore.h
    src/core/PasswordStore.cpp
    src/core/ServerProfile.h
    src/core/ServerProfile.cpp
    src/core/SoftEtherRpcClient.h
    src/core/SoftEtherRpcClient.cpp
    src/core/SoftEtherTypes.h

    # UI layer
    src/ui/ClusterAndSyslogDialog.h
    src/ui/ClusterAndSyslogDialog.cpp
    src/ui/ConfigFileDialog.h
    src/ui/ConfigFileDialog.cpp
    src/ui/CrlDialog.h
    src/ui/CrlDialog.cpp
    src/ui/HubManageDialog.h
    src/ui/HubManageDialog.cpp
    src/ui/L3SwitchDialog.h
    src/ui/L3SwitchDialog.cpp
    src/ui/LocalBridgeDialog.h
    src/ui/LocalBridgeDialog.cpp
    src/ui/LogViewerDialog.h
    src/ui/LogViewerDialog.cpp
    src/ui/DialogStatus.h
    src/ui/RpcStatus.h
    src/ui/MainWindow.h
    src/ui/MainWindow.cpp
    src/ui/PasswordEdit.h
    src/ui/ProfileDialog.h
    src/ui/ProfileDialog.cpp
    src/ui/ProtocolSettingsDialog.h
    src/ui/ProtocolSettingsDialog.cpp
    src/ui/ServerCertAndDdnsDialog.h
    src/ui/ServerCertAndDdnsDialog.cpp
)

# Keep one locale list for catalog updates, compilation and installation.
set(QVPNSMGR_LOCALES ja de fr tr zh_CN zh_TW)
set(TS_FILES)
foreach(locale IN LISTS QVPNSMGR_LOCALES)
    list(APPEND TS_FILES "${CMAKE_CURRENT_SOURCE_DIR}/translations/qvpnsmgr_${locale}.ts")
endforeach()

# Scan only application sources. Embedded license texts are not C++ input.
add_custom_target(qvpnsmgr_lupdate
    COMMAND Qt6::lupdate src -source-language en -ts ${TS_FILES}
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    VERBATIM
)
add_custom_target(update_translations DEPENDS qvpnsmgr_lupdate)

set_source_files_properties(${TS_FILES} PROPERTIES
    OUTPUT_LOCATION "${CMAKE_CURRENT_BINARY_DIR}/translations"
)
qt_add_lrelease(qvpnsmgr TS_FILES ${TS_FILES} QM_FILES_OUTPUT_VARIABLE QM_FILES)

target_compile_definitions(qvpnsmgr PRIVATE
    QVPNSMGR_VERSION="${PROJECT_VERSION}${QVPNSMGR_VERSION_SUFFIX}"
)

qt_add_resources(qvpnsmgr "icons"
    PREFIX "/"
    BASE "resources"
    FILES resources/qvpnsmgr.svg
)

# Keep About's offline copies and the installed license texts in sync.
set(LICENSE_FILES
    LICENSE
    LICENSES/LGPL-3.0-only.txt
    LICENSES/GPL-3.0-only.txt
)
qt_add_resources(qvpnsmgr "licenses"
    PREFIX "/"
    FILES ${LICENSE_FILES}
)

target_include_directories(qvpnsmgr
    PRIVATE
        src
)

target_link_libraries(qvpnsmgr
    PRIVATE
        Qt6::Widgets
        Qt6::Network
        OpenSSL::Crypto
)

if(QVPNSMGR_WITH_QTKEYCHAIN AND Qt6Keychain_FOUND)
    target_link_libraries(qvpnsmgr PRIVATE qt6keychain)
    target_compile_definitions(qvpnsmgr PRIVATE QVPNSMGR_HAS_QTKEYCHAIN)
    message(STATUS "Administrator password storage: QtKeychain")
else()
    message(STATUS "Administrator password storage: prompt at connection time")
endif()

# FHS installation rules
install(TARGETS qvpnsmgr
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)

install(FILES ${QM_FILES}
    DESTINATION "${CMAKE_INSTALL_DATADIR}/qvpnsmgr/translations"
)

install(FILES ${LICENSE_FILES}
    DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/${PROJECT_NAME}"
)

if(UNIX AND NOT APPLE)
    install(FILES resources/qvpnsmgr.desktop
        DESTINATION "${CMAKE_INSTALL_DATADIR}/applications"
    )
    install(FILES resources/qvpnsmgr.svg
        DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps"
    )
    install(FILES resources/io.github.jg8nid.qvpnsmgr.metainfo.xml
        DESTINATION "${CMAKE_INSTALL_DATADIR}/metainfo"
    )
endif()
