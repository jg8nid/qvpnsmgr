// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include "DialogStatus.h"
#include "core/ServerProfile.h"
#include "core/SoftEtherRpcClient.h"

#include <QComboBox>
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTableWidget>

// Dialog for managing Virtual Layer 3 Switches, virtual interfaces, and static routes.
class L3SwitchDialog : public QDialog
{
    Q_OBJECT

public:
    explicit L3SwitchDialog(SoftEtherRpcClient *client,
                            const ServerProfile &profile,
                            const QList<HubSummary> &hubs,
                            QWidget *parent = nullptr);

private slots:
    void refreshSwitches();
    void onSwitchSelectionChanged();
    void updateButtonStates();

    // --- Switch Operations ---
    void onAddSwitch();
    void onDeleteSwitch();
    void onStartSwitch();
    void onStopSwitch();

    // --- Interface Operations ---
    void onAddInterface();
    void onDeleteInterface();

    // --- Routing Table Operations ---
    void onAddRoute();
    void onDeleteRoute();

private:
    QString selectedSwitchName() const;
    bool selectedSwitchOnline() const;

    SoftEtherRpcClient *m_client = nullptr;
    ServerProfile m_profile;
    QList<HubSummary> m_hubs;

    QList<L3SwitchSummary> m_switches;
    QList<L3IfInfo> m_interfaces;
    QList<L3TableEntry> m_routes;

    // --- Switch List Widgets ---
    QTableWidget *m_switchTable = nullptr;
    QLineEdit *m_newSwitchEdit = nullptr;
    QPushButton *m_addSwitchBtn = nullptr;
    QPushButton *m_startSwitchBtn = nullptr;
    QPushButton *m_stopSwitchBtn = nullptr;
    QPushButton *m_delSwitchBtn = nullptr;

    // --- Virtual Interface Widgets ---
    QTableWidget *m_ifTable = nullptr;
    QComboBox *m_ifHubCombo = nullptr;
    QLineEdit *m_ifIpEdit = nullptr;
    QLineEdit *m_ifMaskEdit = nullptr;
    QPushButton *m_addIfBtn = nullptr;
    QPushButton *m_delIfBtn = nullptr;

    // --- Static Routing Table Widgets ---
    QTableWidget *m_routeTable = nullptr;
    QLineEdit *m_routeNetEdit = nullptr;
    QLineEdit *m_routeMaskEdit = nullptr;
    QLineEdit *m_routeGwEdit = nullptr;
    QSpinBox *m_routeMetricSpin = nullptr;
    QPushButton *m_addRouteBtn = nullptr;
    QPushButton *m_delRouteBtn = nullptr;

    DialogStatus *m_statusLabel = nullptr;
};
