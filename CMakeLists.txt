cmake_minimum_required(VERSION 3.20)

option(SHANN_UNITY_BUILD "Enable CMake unity build for ShaNN" ON)
set(SHANN_UNITY_BATCH_SIZE "10" CACHE STRING "Unity build batch size for ShaNN")
option(SHANN_USE_PCH "Enable precompiled headers for ShaNN" ON)
option(SHANN_FAST_OPT "Use fast -Og optimization for Qt GUI compilation (OFF uses -O2)" ON)
option(SHANN_USE_SYSTEM_SQLITE "Link system libsqlite3 instead of compiling bundled sqlite3.c" ON)
option(SHANN_AUTO_CCACHE "Auto-detect ccache/sccache if no compiler launcher is set" ON)
option(SHANN_FAST_LINKER "Auto-detect mold/lld linker if available" ON)

if (SHANN_AUTO_CCACHE AND NOT CMAKE_CXX_COMPILER_LAUNCHER AND NOT CMAKE_C_COMPILER_LAUNCHER)
    find_program(SHANN_CACHE_TOOL NAMES ccache sccache)
    if (SHANN_CACHE_TOOL)
        message(STATUS "Using compiler cache: ${SHANN_CACHE_TOOL}")
        set(CMAKE_C_COMPILER_LAUNCHER "${SHANN_CACHE_TOOL}")
        set(CMAKE_CXX_COMPILER_LAUNCHER "${SHANN_CACHE_TOOL}")
    endif ()
endif ()

project(ShaNN VERSION 0.1.1)

set(CMAKE_OPTIMIZE_DEPENDENCIES ON)
set(CMAKE_AUTOGEN_ORIGIN_DEPENDS OFF)

if (SHANN_FAST_LINKER)
    include(CheckLinkerFlag)
    foreach (_linker mold lld)
        check_linker_flag(CXX "-fuse-ld=${_linker}" "HAVE_LINKER_${_linker}")
        if (HAVE_LINKER_${_linker})
            message(STATUS "Using fast linker: ${_linker}")
            add_link_options("-fuse-ld=${_linker}")
            break()
        endif ()
    endforeach ()
endif ()

set(CMAKE_INCLUDE_CURRENT_DIR ON)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

#### Dead code stripping ####
add_compile_options(-pipe -ffunction-sections -fdata-sections)
add_link_options(-Wl,--gc-sections)

set(QT_DBUS_COMPONENT DBus)
set(QT_DBUS_LIBRARY Qt6::DBus)

find_package(Qt6 REQUIRED COMPONENTS Widgets Network LinguistTools ${QT_DBUS_COMPONENT})

include("cmake/nkr.cmake")

#### Platform Variables ####
include("cmake/linux/linux.cmake")

#### For Dumps ####
add_compile_options(-fno-omit-frame-pointer)

# Qt drops file/line from QMessageLogContext in non-debug builds without this.
add_compile_definitions(QT_MESSAGELOGCONTEXT)

#### default prefix path ####

message("[CMAKE_PREFIX_PATH] ${CMAKE_PREFIX_PATH}")

# for some cross toolchain
list(APPEND CMAKE_FIND_ROOT_PATH ${CMAKE_PREFIX_PATH})
message("[CMAKE_FIND_ROOT_PATH] ${CMAKE_FIND_ROOT_PATH}")

# Must precede every add_subdirectory/add_library below.
set(BUILD_SHARED_LIBS OFF)

include("cmake/print.cmake")

find_package(Threads)

if (NKR_PACKAGE)
    nkr_add_compile_definitions(NKR_CPP_USE_APPDATA)
endif ()

# Distro packaging hooks: a core reached through a PATH wrapper, and prefixes the app cannot chmod itself.
if (NKR_CORE_IN_PATH)
    nkr_add_compile_definitions(NKR_CORE_IN_PATH)
endif ()
if (NKR_ELEVATION_HINT)
    nkr_add_compile_definitions(NKR_ELEVATION_HINT="${NKR_ELEVATION_HINT}")
endif ()
if (NKR_DESKTOP_EXEC)
    nkr_add_compile_definitions(NKR_DESKTOP_EXEC="${NKR_DESKTOP_EXEC}")
endif ()

# Shared compile options for ShaNN and shann_pch so flags match 100% (-Winvalid-pch).
# Declared before myproto/shann_3rdparty so Ninja starts compiling the PCH at t=0.
if (SHANN_FAST_OPT)
    set(SHANN_TARGET_COMPILE_OPTIONS
            $<$<CONFIG:RelWithDebInfo>:-Og>
            $<$<CONFIG:RelWithDebInfo>:-g1>
            $<$<CONFIG:Release>:-Og>
    )
else ()
    set(SHANN_TARGET_COMPILE_OPTIONS
            $<$<CONFIG:RelWithDebInfo>:-g1>
            $<$<CONFIG:Release>:-O2>
    )
endif ()

if (SHANN_USE_PCH)
    add_library(shann_pch OBJECT "${CMAKE_CURRENT_SOURCE_DIR}/cmake/pch_dummy.cpp")
    set_target_properties(shann_pch PROPERTIES
            AUTOUIC OFF AUTOMOC OFF AUTORCC OFF UNITY_BUILD OFF)
    target_include_directories(shann_pch PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}
            ${CMAKE_CURRENT_SOURCE_DIR}/3rdparty/simple-protobuf/include)
    target_link_libraries(shann_pch PRIVATE Qt6::Widgets Qt6::Network ${QT_DBUS_LIBRARY})
    target_compile_options(shann_pch PRIVATE ${SHANN_TARGET_COMPILE_OPTIONS})
    target_precompile_headers(shann_pch PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/cmake/pch.hpp")
endif ()

include("cmake/myproto.cmake")
list(APPEND NKR_EXTERNAL_TARGETS myproto)

# Sources
set(PROJECT_SOURCES
        ${PLATFORM_SOURCES}

        src/main.cpp
        src/global/Configs.cpp
        src/global/Utils.cpp
        include/global/LogBuffer.hpp
        src/global/LogBuffer.cpp
        include/global/Validation.hpp
        src/global/Validation.cpp
        include/global/Logger.hpp
        src/global/Logger.cpp
        include/global/PeriodicRunner.hpp
        src/global/PeriodicRunner.cpp
        src/global/HTTPRequestHelper.cpp
        src/global/DeviceDetailsHelper.cpp
        src/global/CountryHelper.cpp
        include/global/ExitLookup.hpp
        src/global/ExitLookup.cpp
        include/global/LocalNetwork.hpp
        src/global/LocalNetwork.cpp
        include/global/RunningProfiles.hpp
        src/global/RunningProfiles.cpp
        include/global/Notice.hpp
        src/global/Notice.cpp

        3rdparty/QtExtKeySequenceEdit.cpp
        3rdparty/QrDecoder.cpp

        3rdparty/qv2ray/v2/ui/QvAutoCompleteTextEdit.cpp

        src/api/RPC.cpp
        include/api/DataStream.h
        src/api/DataStream.cpp

        src/stats/traffic/TrafficLooper.cpp
        include/stats/traffic/TrafficLine.hpp
        include/stats/StatsSink.hpp
        include/stats/traffic/TrafficStatsManager.hpp
        src/stats/traffic/TrafficStatsManager.cpp

        include/configs/sub/GroupUpdater.hpp
        src/configs/sub/GroupUpdater.cpp
        include/configs/sub/SubscriptionScan.hpp
        include/configs/sub/SubscriptionParser.hpp
        src/configs/sub/SubscriptionParser.cpp
        include/configs/sub/ImportReport.hpp
        src/configs/sub/ImportReport.cpp
        include/configs/ParseDiagnostics.h
        src/configs/ParseDiagnostics.cpp
        include/configs/sub/SubscriptionReconcile.hpp
        src/configs/sub/SubscriptionReconcile.cpp
        include/configs/sub/SubscriptionFilter.hpp
        src/configs/sub/SubscriptionFilter.cpp
        include/configs/sub/RouteUpdater.hpp
        src/configs/sub/RouteUpdater.cpp

        include/sys/Process.hpp
        src/sys/Process.cpp

        include/sys/KillSwitch.hpp
        src/sys/KillSwitch.cpp

        include/sys/ProcessMetrics.hpp
        src/sys/ProcessMetrics.cpp

        include/sys/CoreDiagnostics.hpp
        src/sys/CoreDiagnostics.cpp

        include/sys/UrlScheme.hpp
        src/sys/UrlScheme.cpp

        include/sys/SystemProxy.hpp

        include/sys/GlobalHotkeys.hpp
        include/sys/GlobalHotkeyBackend.hpp
        src/sys/GlobalHotkeys.cpp

        include/ui/setting/ThemeManager.hpp
        src/ui/setting/ThemeManager.cpp
        src/ui/setting/Icon.cpp

        src/ui/mainWindow/mainwindow_setup.cpp
        src/ui/mainWindow/mainwindow_events.cpp
        src/ui/mainWindow/mainwindow_groups.cpp
        src/ui/mainWindow/mainwindow_view.cpp
        src/ui/mainWindow/mainwindow_connections.cpp
        src/ui/mainWindow/mainwindow_profiles.cpp
        src/ui/mainWindow/mainwindow_deeplink.cpp
        src/ui/mainWindow/mainwindow_system.cpp
        src/ui/mainWindow/mainwindow_log.cpp
        src/ui/mainWindow/mainwindow_icons.cpp
        src/ui/mainWindow/mainwindow_menus.cpp
        src/ui/mainWindow/mainwindow_hotkeys.cpp
        src/ui/mainWindow/mainwindow_palette.cpp
        src/ui/mainWindow/mainwindow_profile_lifecycle.cpp
        src/ui/mainWindow/mainwindow_engine_control.cpp
        src/ui/mainWindow/mainwindow_policy.cpp
        include/ui/mainWindow/MainWindowInternal.h
        include/ui/mainwindow.h
        include/ui/mainwindow.ui
        include/ui/widget/StartStopButton.hpp
        src/ui/widget/StartStopButton.cpp
        include/ui/widget/TrayIcon.hpp
        src/ui/widget/TrayIcon.cpp
        include/ui/widget/TrayPopupFrame.hpp
        src/ui/widget/TrayPopupFrame.cpp
        include/ui/widget/TrayModeSelector.hpp
        src/ui/widget/TrayModeSelector.cpp
        include/ui/widget/TrayProfileSelector.hpp
        src/ui/widget/TrayProfileSelector.cpp
        include/ui/widget/SubscriptionInfoCard.hpp
        src/ui/widget/SubscriptionInfoCard.cpp
        include/ui/widget/SeriesBuffer.h
        src/ui/widget/SeriesBuffer.cpp
        include/ui/widget/LiveChart.h
        src/ui/widget/LiveChart.cpp
        include/ui/widget/MuxSettingsWidget.h
        src/ui/widget/MuxSettingsWidget.cpp
        include/ui/widget/ResolverSourceWidget.h
        src/ui/widget/ResolverSourceWidget.cpp
        include/ui/widget/ElidingLabel.hpp
        src/ui/widget/ElidingLabel.cpp
        include/ui/widget/DataView.hpp
        src/ui/widget/DataView.cpp
        include/ui/widget/LogView.hpp
        src/ui/widget/LogView.cpp
        include/ui/widget/BusySpinner.hpp
        src/ui/widget/BusySpinner.cpp
        include/ui/widget/DnsServerListEdit.h
        src/ui/widget/DnsServerListEdit.cpp
        include/ui/widget/json/JsonTree.h
        src/ui/widget/json/JsonTree.cpp
        include/ui/widget/json/JsonValidator.h
        include/ui/widget/json/JsonCodeEdit.h
        src/ui/widget/json/JsonCodeEdit.cpp
        include/ui/widget/json/JsonIssueList.h
        src/ui/widget/json/JsonIssueList.cpp
        include/ui/widget/json/JsonEditorDialog.h
        src/ui/widget/json/JsonEditorDialog.cpp
        include/ui/utils/DataViewContent.h
        include/ui/utils/DataViewGenerator.h
        src/ui/utils/DataViewGenerator.cpp
        include/ui/utils/LatencyGrade.h
        include/ui/utils/ProfilesTableModel.h
        src/ui/utils/ProfilesTableModel.cpp
        include/ui/utils/ProfilesFilterProxyModel.h
        src/ui/utils/ProfilesFilterProxyModel.cpp
        include/ui/utils/ProfilesTableView.h
        src/ui/utils/ProfilesTableView.cpp
        include/ui/utils/ProfilesTableVerticalHeader.h
        src/ui/utils/ProfilesTableVerticalHeader.cpp
        include/ui/utils/ProfilesTableMotion.h
        src/ui/utils/ProfilesTableMotion.cpp
        include/ui/utils/MotionPrefs.h
        src/ui/utils/MotionPrefs.cpp
        include/ui/utils/ServiceCheckHtml.h
        src/ui/utils/ServiceCheckHtml.cpp
        include/ui/utils/ServiceIcons.h
        src/ui/utils/ServiceIcons.cpp
        include/ui/setting/ServiceCheckSelector.h
        src/ui/setting/ServiceCheckSelector.cpp
        include/ui/utils/ProfilesTableFilterHeader.h
        include/ui/utils/ConnectionsFilterHeader.h
        include/ui/utils/HeaderSortArrow.h
        include/ui/utils/ItemViewFit.h
        include/ui/utils/ConnectionCloseDelegate.h
        src/ui/utils/ConnectionCloseDelegate.cpp
        include/ui/utils/ConnectionsTreeModel.h
        src/ui/utils/ConnectionsTreeModel.cpp
        include/ui/utils/ProcessIcon.h
        src/ui/utils/ProcessIcon.cpp
        include/ui/utils/ConnectionsTreeFilterProxyModel.h
        src/ui/utils/ConnectionsTreeFilterProxyModel.cpp
        include/ui/utils/ScreenQrScanner.h
        src/ui/utils/ScreenQrScanner.cpp
        include/ui/utils/NoWheelComboBox.h
        include/ui/utils/MenuStayOpen.h
        include/ui/utils/MyPlainTextEdit.h
        include/ui/utils/GuiUtils.hpp
        src/ui/utils/GuiUtils.cpp
        include/ui/utils/Disclosure.hpp
        include/ui/utils/ValidationForm.h
        src/ui/utils/ValidationForm.cpp
        include/ui/utils/CommandPalette.h
        src/ui/utils/CommandPalette.cpp
        include/ui/utils/SettingsIndex.h
        src/ui/utils/SettingsIndex.cpp
        include/ui/utils/ThemedIcon.hpp
        src/ui/utils/ThemedIcon.cpp

        include/ui/profile/dialog_edit_profile.h
        src/ui/profile/dialog_edit_profile.cpp
        src/ui/profile/dialog_edit_profile_xray.cpp
        src/ui/profile/dialog_edit_profile_xhttp.cpp
        src/ui/profile/dialog_edit_profile_xdrive.cpp
        src/ui/profile/dialog_edit_profile_kcp.cpp
        include/ui/profile/dialog_edit_profile.ui
        include/ui/group/dialog_edit_group.h
        src/ui/group/dialog_edit_group.cpp
        include/ui/group/dialog_edit_group.ui
        include/ui/group/dialog_edit_group_advanced.h
        src/ui/group/dialog_edit_group_advanced.cpp
        include/ui/group/dialog_edit_group_advanced.ui

        include/ui/profile/edit_chain.h
        src/ui/profile/edit_chain.cpp
        include/ui/profile/edit_chain.ui
        include/ui/profile/edit_shadowsocks.h
        src/ui/profile/edit_shadowsocks.cpp
        include/ui/profile/edit_shadowsocks.ui
        include/ui/profile/edit_vmess.h
        src/ui/profile/edit_vmess.cpp
        include/ui/profile/edit_vmess.ui
        include/ui/profile/edit_trojan.h
        src/ui/profile/edit_trojan.cpp
        include/ui/profile/edit_trojan.ui
        include/ui/profile/edit_http.h
        src/ui/profile/edit_http.cpp
        include/ui/profile/edit_http.ui
        include/ui/profile/edit_socks.h
        src/ui/profile/edit_socks.cpp
        include/ui/profile/edit_socks.ui

        include/ui/profile/edit_custom.h
        src/ui/profile/edit_custom.cpp
        include/ui/profile/edit_custom.ui

        include/ui/profile/edit_extra_core.h
        src/ui/profile/edit_extra_core.cpp
        include/ui/profile/edit_extra_core.ui

        include/ui/profile/edit_wireguard.h
        src/ui/profile/edit_wireguard.cpp
        include/ui/profile/edit_wireguard.ui
        include/ui/profile/edit_hysteria.h
        src/ui/profile/edit_hysteria.cpp
        include/ui/profile/edit_hysteria.ui




        include/ui/profile/editor_table_utils.h









        src/ui/setting/dialog_basic_settings.cpp
        include/ui/setting/dialog_basic_settings.h
        include/ui/setting/dialog_basic_settings.ui

        src/ui/setting/DiagnosticsTab.cpp
        include/ui/setting/DiagnosticsTab.h
        include/ui/setting/DiagnosticsTab.ui

        src/ui/group/dialog_manage_groups.cpp
        include/ui/group/dialog_manage_groups.h
        include/ui/group/dialog_manage_groups.ui

        src/ui/setting/dialog_manage_routes.cpp
        include/ui/setting/dialog_manage_routes.h
        include/ui/setting/dialog_manage_routes.ui

        src/ui/setting/dialog_process_bypass.cpp
        include/ui/setting/dialog_process_bypass.h

        src/ui/setting/dialog_vpn_settings.cpp
        include/ui/setting/dialog_vpn_settings.h
        include/ui/setting/dialog_vpn_settings.ui

        src/ui/setting/dialog_preset_settings.cpp
        include/ui/setting/dialog_preset_settings.h
        include/ui/setting/dialog_preset_settings.ui




        include/ui/utils/ReorderListWidget.h
        src/ui/utils/ReorderListWidget.cpp



        src/ui/stats/dialog_traffic_stats.cpp
        include/ui/stats/dialog_traffic_stats.h
        include/ui/stats/dialog_traffic_stats.ui
        src/ui/stats/TrafficChartWidget.cpp
        include/ui/stats/TrafficChartWidget.h

        src/ui/stats/RuntimeStatsWidget.cpp
        include/ui/stats/RuntimeStatsWidget.h
        include/ui/stats/RuntimeStatsWidget.ui

        src/ui/setting/dialog_integration.cpp
        include/ui/setting/dialog_integration.h
        include/ui/setting/dialog_integration.ui

        src/ui/profile/ProxyItem.cpp
        include/ui/profile/ProxyItem.h
        include/ui/profile/ProxyItem.ui
        src/ui/group/GroupItem.cpp
        include/ui/group/GroupItem.h
        include/ui/group/GroupItem.ui
        src/ui/setting/RouteItem.cpp
        include/ui/setting/RouteItem.h
        include/ui/setting/RouteItem.ui
        src/ui/setting/route/RouteEditorCommon.cpp
        include/ui/setting/route/RouteEditorCommon.h
        src/ui/setting/route/RouteEditorWidgets.cpp
        include/ui/setting/route/RouteEditorWidgets.h
        src/ui/setting/route/RouteRulesPage.cpp
        include/ui/setting/route/RouteRulesPage.h
        src/ui/setting/route/RouteRuleList.cpp
        include/ui/setting/route/RouteRuleList.h
        src/ui/setting/route/RouteRuleEditor.cpp
        include/ui/setting/route/RouteRuleEditor.h
        src/ui/setting/route/RouteThenPicker.cpp
        include/ui/setting/route/RouteThenPicker.h
        src/ui/setting/route/RouteQuickLists.cpp
        include/ui/setting/route/RouteQuickLists.h
        src/ui/setting/route/RouteQuickListsPage.cpp
        include/ui/setting/route/RouteQuickListsPage.h

        src/ui/setting/RouteDnsEditor.cpp
        include/ui/setting/RouteDnsEditor.h
        src/ui/setting/dialog_compound_test.cpp
        include/ui/setting/dialog_compound_test.h

        include/stats/connections/connectionLister.hpp
        src/stats/connectionLister/connectionLister.cpp
        include/configs/baseConfig.h
        include/configs/common/Outbound.h
        include/configs/common/OutboundFactory.h
        include/configs/common/Protocols.h

        # common impl
        src/configs/common/Outbound.cpp
        src/configs/common/Protocols.cpp
        include/configs/common/ResolverSource.h
        src/configs/common/ResolverSource.cpp
        include/configs/outbounds/socks.h
        include/configs/outbounds/http.h
        include/configs/outbounds/hysteria.h
        include/configs/outbounds/shadowsocks.h
        include/configs/outbounds/vmess.h
        include/configs/outbounds/trojan.h
        
        # outbounds impl
        src/configs/outbounds/http.cpp
        src/configs/outbounds/hysteria.cpp
        src/configs/outbounds/shadowsocks.cpp
        src/configs/outbounds/socks.cpp
        src/configs/outbounds/trojan.cpp
        src/configs/outbounds/vmess.cpp
        src/configs/outbounds/wireguard.cpp
        src/configs/outbounds/custom.cpp
        include/configs/generate.h
        include/configs/ConfigBuild.h
        include/configs/DnsAddress.h
        src/configs/DnsAddress.cpp
        include/configs/EndpointOverride.h
        include/configs/generate_internal.h
        src/configs/generate.cpp
        src/configs/generate_profiles.cpp
        src/configs/generate_dns.cpp
        src/configs/generate_outbounds.cpp
        src/configs/generate_route.cpp
        src/configs/generate_test.cpp
        include/configs/common/utils.h
        src/configs/common/utils.cpp
        include/configs/outbounds/custom.h
        include/configs/outbounds/chain.h
        include/configs/HopPath.h
        src/configs/HopPath.cpp
        include/configs/outbounds/extracore.h
        include/ui/profile/edit_advanced.h
        src/ui/profile/edit_advanced.cpp
        include/ui/profile/edit_advanced.ui
        include/configs/common/xrayStreamSetting.h
        include/configs/outbounds/xrayVless.h
        include/configs/common/xrayMultiplex.h
        src/configs/common/xrayMultiplex.cpp
        src/configs/common/xrayStreamSetting.cpp
        src/configs/outbounds/xrayVless.cpp
        include/ui/profile/edit_xrayvless.h
        src/ui/profile/edit_xrayvless.cpp
        include/ui/profile/edit_xrayvless.ui
        include/ui/profile/edit_direct.h
        include/ui/profile/edit_direct.ui
        src/ui/profile/edit_direct.cpp

        include/database/Database.h
        include/database/EntityTable.h
        src/database/Database.cpp
        include/database/ProfilesRepo.h
        include/database/GroupsRepo.h
        include/database/RoutesRepo.h
        include/database/SettingsRepo.h
        include/database/TrafficStatsRepo.h
        include/database/MarkersRepo.h

        include/database/entities/Profile.h
        include/database/entities/Group.h
        include/database/entities/GroupSort.h
        include/database/entities/RouteProfile.h
        include/database/entities/RouteRule.h
        include/database/entities/EndpointSource.h

        src/database/entities/Profile.cpp
        src/database/entities/Group.cpp
        src/database/entities/RouteProfile.cpp
        src/database/entities/RouteRule.cpp
        src/database/entities/EndpointSource.cpp

        src/database/ProfilesRepo.cpp
        src/database/GroupsRepo.cpp
        src/database/RoutesRepo.cpp
        src/database/TrafficStatsRepo.cpp
        src/database/MarkersRepo.cpp

        include/database/DatabaseManager.h
        src/database/DatabaseManager.cpp

        include/database/SettingsValues.h
        include/database/SettingsSchema.h
        src/database/SettingsSchema.cpp
        include/database/SettingsRepo.h
        src/database/SettingsRepo.cpp
        include/global/Common.h
        src/global/Common.cpp
        include/ui/app/GuiStartup.h
        src/ui/app/GuiStartup.cpp
        include/ui/app/dialog_about.h
        src/ui/app/dialog_about.cpp
)



# Appended last so engine TUs form trailing MSVC unity batches: adding one never regroups the batches above.
set(ENGINE_SOURCES
        include/engine/EngineTypes.h
        include/engine/EngineControl.h
        include/engine/EnginePolicy.h
        include/engine/EngineTr.h
        include/engine/ThreadCheck.h
        include/engine/Lifecycle.h
        src/engine/Lifecycle.cpp
        include/engine/EngineEvents.h
        src/engine/EngineEvents.cpp
        include/engine/app/Bootstrap.h
        src/engine/app/Bootstrap.cpp
        include/engine/app/DataDirLock.h
        src/engine/app/DataDirLock.cpp
        include/engine/app/ConfigDump.h
        src/engine/app/ConfigDump.cpp
        include/engine/EditLocks.h
        src/engine/EditLocks.cpp
        include/engine/services/ServiceTypes.h
        include/engine/services/ImportService.h
        src/engine/services/ImportService.cpp
        include/engine/services/GroupService.h
        src/engine/services/GroupService.cpp
        include/engine/services/ProfileService.h
        src/engine/services/ProfileService.cpp
        include/engine/services/SettingsRegistry.h
        src/engine/services/SettingsRegistry.cpp
        include/engine/services/SettingsService.h
        src/engine/services/SettingsService.cpp
        include/engine/services/BackupArchive.h
        src/engine/services/BackupArchive.cpp
        include/engine/services/WebDavBackup.h
        src/engine/services/WebDavBackup.cpp
        include/engine/services/AssetUpdates.h
        src/engine/services/AssetUpdates.cpp
        include/engine/services/StatsService.h
        src/engine/services/StatsService.cpp
        include/engine/services/RouteService.h
        src/engine/services/RouteService.cpp
        include/engine/tests/TestObserver.h
        include/engine/tests/TestRunner.h
        src/engine/tests/TestRunner.cpp
        include/engine/tests/ServiceChecks.h
        src/engine/tests/ServiceChecks.cpp
        include/engine/connection/ConnectionManager.h
        src/engine/connection/ConnectionManager.cpp
        src/engine/connection/ConnectionModes.cpp
        include/engine/connection/EngineState.h
        src/engine/connection/EngineState.cpp
        include/engine/connection/StartCoordinator.h
        src/engine/connection/StartCoordinator.cpp
        include/engine/app/InstanceServer.h
        src/engine/app/InstanceServer.cpp
        include/engine/app/ExitController.h
        src/engine/app/ExitController.cpp
        include/engine/EngineHost.h
        src/engine/EngineHost.cpp
        include/engine/RuntimeOptions.h
        include/engine/app/ExitCodes.h
        include/engine/supervisor/CoreSupervisor.h
        src/engine/supervisor/CoreSupervisor.cpp
)
list(APPEND PROJECT_SOURCES ${ENGINE_SOURCES})

# Non-Qt 3rdparty C/C++ library compiled independently at -O1 -g0.
set(SHANN_3RDPARTY_SOURCES
        3rdparty/qrcodegen.cpp

        3rdparty/quirc/decode.c
        3rdparty/quirc/identify.c
        3rdparty/quirc/quirc.c
        3rdparty/quirc/version_db.c

        3rdparty/monocypher/monocypher.c
        3rdparty/monocypher/monocypher.h

        3rdparty/SQLiteCpp/src/Backup.cpp
        3rdparty/SQLiteCpp/src/Column.cpp
        3rdparty/SQLiteCpp/src/Database.cpp
        3rdparty/SQLiteCpp/src/Exception.cpp
        3rdparty/SQLiteCpp/src/Savepoint.cpp
        3rdparty/SQLiteCpp/src/Statement.cpp
        3rdparty/SQLiteCpp/src/Transaction.cpp
)

set(SHANN_SQLITE_TARGET "")
if (SHANN_USE_SYSTEM_SQLITE)
    find_package(SQLite3 QUIET)
    if (SQLite3_FOUND)
        set(SHANN_SQLITE_TARGET SQLite::SQLite3)
        message(STATUS "Using system SQLite3 package")
    else ()
        find_library(SHANN_SQLITE3_LIBRARY NAMES sqlite3 libsqlite3.so.0)
        if (SHANN_SQLITE3_LIBRARY)
            set(SHANN_SQLITE_TARGET "${SHANN_SQLITE3_LIBRARY}")
            message(STATUS "Using system sqlite3 library: ${SHANN_SQLITE3_LIBRARY}")
        endif ()
    endif ()
endif ()

if (NOT SHANN_SQLITE_TARGET)
    message(STATUS "Bundling 3rdparty/SQLiteCpp/src/sqlite3.c")
    list(APPEND SHANN_3RDPARTY_SOURCES 3rdparty/SQLiteCpp/src/sqlite3.c)
endif ()

add_library(shann_3rdparty STATIC ${SHANN_3RDPARTY_SOURCES})
target_include_directories(shann_3rdparty PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(shann_3rdparty PRIVATE $<$<NOT:$<CONFIG:Debug>>:-O1 -g0>)
if (SHANN_SQLITE_TARGET)
    target_link_libraries(shann_3rdparty PUBLIC ${SHANN_SQLITE_TARGET})
else ()
    # Verified to link. OMIT_VIRTUALTABLE/VIEW/ANALYZE/CTE/WINDOWFUNC/DECLTYPE all break this build.
    target_compile_definitions(shann_3rdparty PRIVATE
            SQLITE_DQS=0
            SQLITE_DEFAULT_MEMSTATUS=0
            SQLITE_DEFAULT_WAL_SYNCHRONOUS=1
            SQLITE_LIKE_DOESNT_MATCH_BLOBS
            SQLITE_MAX_EXPR_DEPTH=0
            SQLITE_UNTESTABLE
            SQLITE_OMIT_DEPRECATED
            SQLITE_OMIT_SHARED_CACHE
            SQLITE_OMIT_PROGRESS_CALLBACK
            SQLITE_OMIT_AUTHORIZATION
            SQLITE_OMIT_LOAD_EXTENSION
            SQLITE_OMIT_COMPLETE
            SQLITE_OMIT_GET_TABLE
            SQLITE_OMIT_TRACE
            SQLITE_OMIT_UTF16
            SQLITE_OMIT_INCRBLOB
            SQLITE_OMIT_DESERIALIZE
            SQLITE_OMIT_JSON
    )
endif ()

# Qt exe
qt_add_executable(ShaNN
        MANUAL_FINALIZATION
        ${PROJECT_SOURCES}
)

option(THRONE_ENGINE_LINT "Check the engine/UI boundary on every build" ON)
if (THRONE_ENGINE_LINT)
    add_custom_target(engine_boundary
            COMMAND ${CMAKE_COMMAND} -DROOT=${CMAKE_SOURCE_DIR} -P ${CMAKE_SOURCE_DIR}/cmake/EngineBoundary.cmake
            COMMENT "Checking the engine/UI boundary"
            VERBATIM)
    add_dependencies(ShaNN engine_boundary)
endif ()
add_dependencies(ShaNN myproto_hdr)

# Target

set_property(TARGET ShaNN PROPERTY AUTOUIC ON)
set_property(TARGET ShaNN PROPERTY AUTOMOC ON)
set_property(TARGET ShaNN PROPERTY AUTORCC OFF)

target_compile_options(ShaNN PRIVATE ${SHANN_TARGET_COMPILE_OPTIONS})

if (SHANN_USE_PCH)
    target_precompile_headers(ShaNN REUSE_FROM shann_pch)
endif ()

if (SHANN_UNITY_BUILD)
    set_target_properties(ShaNN PROPERTIES
            UNITY_BUILD ON
            UNITY_BUILD_BATCH_SIZE ${SHANN_UNITY_BATCH_SIZE}
    )
endif ()

# Listed mid-way, they would regroup every unity batch after them.
set_property(SOURCE src/ui/utils/ProfilesTableMotion.cpp src/ui/utils/MotionPrefs.cpp src/ui/widget/DataView.cpp src/ui/widget/BusySpinner.cpp
             src/api/DataStream.cpp
             src/configs/HopPath.cpp
             src/sys/linux/GlobalHotkeysX11.cpp
             src/sys/linux/GlobalHotkeysKde.cpp
             src/sys/linux/GlobalHotkeysWayland.cpp
             PROPERTY SKIP_UNITY_BUILD_INCLUSION ON)

# Target Source Translations

set(TS_FILES
        res/translations/zh_CN.ts
        res/translations/fa_IR.ts
        res/translations/ru_RU.ts
        res/translations/ar_SA.ts
)
set(LUPDATE_OPTIONS
        -locations none -no-obsolete
)
# lupdate sees only the target's include paths; without the repo root it cannot resolve EngineTr.h, and files the
# MainWindowTr::tr strings under a MainWindowTr context instead of MainWindow.
target_include_directories(ShaNN PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
qt_add_lupdate(ShaNN TS_FILES ${TS_FILES} OPTIONS ${LUPDATE_OPTIONS})
qt_add_lrelease(ShaNN TS_FILES ${TS_FILES} QM_FILES_OUTPUT_VARIABLE QM_FILES)

configure_file(res/translations/translations.qrc ${CMAKE_BINARY_DIR} COPYONLY)

set(SHANN_QRC_FILES
        res/Throne.qrc
        ${QV2RAY_RC}
        res/darkstyle.qrc
        res/theme/feiyangqingyun/qss.qrc
        ${CMAKE_BINARY_DIR}/translations.qrc
)
if (Qt6_VERSION VERSION_GREATER_EQUAL 6.9.0)
    list(APPEND SHANN_QRC_FILES res/EmojiFont.qrc)
    # rcc's default threshold leaves these TTFs uncompressed.
    set_property(SOURCE res/EmojiFont.qrc
            PROPERTY AUTORCC_OPTIONS "--compress-algo;zlib;--compress;9;--threshold;5")
endif ()
set_source_files_properties(${CMAKE_BINARY_DIR}/translations.qrc
        PROPERTIES OBJECT_DEPENDS "${QM_FILES}")

add_library(shann_resources OBJECT ${SHANN_QRC_FILES})
set_target_properties(shann_resources PROPERTIES
        AUTORCC ON AUTOMOC OFF AUTOUIC OFF UNITY_BUILD OFF)
target_link_libraries(shann_resources PRIVATE Qt6::Core)
target_compile_options(shann_resources PRIVATE $<$<NOT:$<CONFIG:Debug>>:-O1 -g0>)
add_dependencies(shann_resources ShaNN_lrelease)
target_sources(ShaNN PRIVATE $<TARGET_OBJECTS:shann_resources>)

# Target Link

target_link_libraries(ShaNN PRIVATE
        Qt6::Widgets Qt6::Network ${QT_DBUS_LIBRARY}
        Threads::Threads
        shann_3rdparty
        ${NKR_EXTERNAL_TARGETS}
        ${PLATFORM_LIBRARIES}
)

qt_finalize_executable(ShaNN)
