// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include "core/ServerProfile.h"
#include "core/SoftEtherRpcClient.h"

#include <optional>

#include <QAction>
#include <QHash>
#include <QLabel>
#include <QList>
#include <QListWidget>
#include <QMainWindow>
#include <QPointer>
#include <QPushButton>
#include <QSet>
#include <QString>
#include <QTableWidget>

class QMessageBox;

// Runtime connection state and cached server metadata per profile.
struct ServerSessionState
{
    bool connected = false;
    bool certificateRejected = false;
    std::optional<ServerInfo> serverInfo;
    std::optional<ServerCapabilities> capabilities;
    QList<HubSummary> hubs;
};

// Primary application window managing server connection profiles, Virtual HUBs, and server-wide dialogs.
class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);

private slots:
    // --- Profile & Connection Management ---
    void onAddProfile();
    void onEditProfile();
    void onDeleteProfile();
    void onProfileSelectionChanged();
    void onConnectSelected();
    void onDisconnectSelected();
    void onRefresh();

    // --- Virtual HUB Operations ---
    void onCreateHub();
    void onToggleHubOnline();
    void onDeleteHub();
    void onManageHub();
    void onExportHubVpnFile();

    // --- Server-level Administration Dialogs ---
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
    void showRpcFailure(const RpcFailure &failure);
    void showAbout();
    static void showLicense(QWidget *parent, const QString &path);
    void showServerStatus(const QString &profileId, const ServerStatusInfo &st);
    void saveProfile(ServerProfile profile);
    void removePassword(const QString &id);
    void editServerPassword(QString id, bool required);
    void passwordChanged(const QString &id, const QString &password);
    void reloadProfileList();
    int currentProfileIndex() const;
    const ServerProfile *currentProfile() const;
    ServerProfile *findProfileById(const QString &profileId);
    QString selectedHubName() const;
    bool selectedHubIsOnline() const;
    void renderSelectedServerView();
    void updateActionStates();

    // --- Core Client & State ---
    SoftEtherRpcClient *m_client = nullptr;
    QList<ServerProfile> m_profiles;
    QSet<QString> m_passwordJobs;
    QPointer<QMessageBox> m_errorBox;
    QStringList m_errorDetails;
    // An entry exists from the start of a connection attempt until failure or disconnect.
    QHash<QString, ServerSessionState> m_sessions;

    // --- Toolbar Actions ---
    QAction *m_connectAction = nullptr;
    QAction *m_disconnectAction = nullptr;
    QAction *m_refreshAction = nullptr;

    // --- Profile List & server Overview Widgets ---
    QListWidget *m_profileList = nullptr;
    QLabel *m_serverSummaryLabel = nullptr;
    QTableWidget *m_hubTable = nullptr;

    // --- Virtual HUB action Buttons ---
    QPushButton *m_createHubBtn = nullptr;
    QPushButton *m_toggleOnlineBtn = nullptr;
    QPushButton *m_deleteHubBtn = nullptr;
    QPushButton *m_manageHubBtn = nullptr;
    QPushButton *m_exportVpnBtn = nullptr;

    // --- Server-level Administration Buttons ---
    QPushButton *m_changePwBtn = nullptr;
    QPushButton *m_localBridgeBtn = nullptr;
    QPushButton *m_protocolBtn = nullptr;
    QPushButton *m_certDdnsBtn = nullptr;
    QPushButton *m_configFileBtn = nullptr;

    // --- Layer 3 Switch and Clustering / Syslog Dialogs ---
    QPushButton *m_l3SwitchBtn = nullptr;
    QPushButton *m_clusterSyslogBtn = nullptr;

    QPushButton *m_serverStatusBtn = nullptr;
    QPushButton *m_logViewerBtn = nullptr;
};
