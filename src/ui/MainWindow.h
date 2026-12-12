// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include <QAction>
#include <QHash>
#include <QLabel>
#include <QListWidget>
#include <QMainWindow>
#include <QPushButton>
#include <QTableWidget>
#include <optional>

#include "core/ServerProfile.h"
#include "core/SoftEtherRpcClient.h"

// Runtime connection state and cached server metadata per profile.
struct ServerSessionState
{
    bool connected = false;
    std::optional<ServerInfo> serverInfo;
    QList<HubSummary> hubs;
};

// Primary application window managing server connection profiles, Virtual HUBs, and server-wide dialogs.
class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);

private slots:
    // Profile & connection management
    void onAddProfile();
    void onEditProfile();
    void onDeleteProfile();
    void onProfileSelectionChanged();
    void onConnectSelected();
    void onDisconnectSelected();
    void onRefresh();

    // Virtual HUB operations
    void onCreateHub();
    void onToggleHubOnline();
    void onDeleteHub();
    void onManageHub();
    void onExportHubVpnFile();

    // Server-level administration dialogs
    void onChangeServerPassword();
    void onLocalBridgeSettings();
    void onProtocolSettings();
    void onCertAndDdnsSettings();
    void onConfigFileSettings();

    void onL3SwitchSettings();
    void onClusterAndSyslogSettings();

    void onServerStatus();
    void onLogViewer();

private:
    void reloadProfileList();
    void renderSelectedServerView();
    int currentProfileIndex() const;
    const ServerProfile *currentProfile() const;
    ServerProfile *findProfileById(const QString &profileId);
    QString selectedHubName() const;
    bool selectedHubIsOnline() const;
    void updateActionStates();

    // Core client & state
    SoftEtherRpcClient *m_client = nullptr;
    QList<ServerProfile> m_profiles;
    QHash<QString, ServerSessionState> m_sessions;

    // Toolbar actions
    QAction *m_connectAction = nullptr;
    QAction *m_disconnectAction = nullptr;
    QAction *m_refreshAction = nullptr;

    // Profile list & server overview widgets
    QListWidget *m_profileList = nullptr;
    QLabel *m_serverSummaryLabel = nullptr;
    QTableWidget *m_hubTable = nullptr;

    // Virtual HUB action buttons
    QPushButton *m_createHubBtn = nullptr;
    QPushButton *m_toggleOnlineBtn = nullptr;
    QPushButton *m_deleteHubBtn = nullptr;
    QPushButton *m_manageHubBtn = nullptr;
    QPushButton *m_exportVpnBtn = nullptr;

    // Server-level administration buttons
    QPushButton *m_changePwBtn = nullptr;
    QPushButton *m_localBridgeBtn = nullptr;
    QPushButton *m_protocolBtn = nullptr;
    QPushButton *m_certDdnsBtn = nullptr;
    QPushButton *m_configFileBtn = nullptr;

    // Layer 3 Switch and Clustering / Syslog dialogs
    QPushButton *m_l3SwitchBtn = nullptr;
    QPushButton *m_clusterSyslogBtn = nullptr;

    QPushButton *m_serverStatusBtn = nullptr;
    QPushButton *m_logViewerBtn = nullptr;
};
