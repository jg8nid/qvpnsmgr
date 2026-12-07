// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include <QComboBox>
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QRadioButton>
#include <QTableWidget>

#include "core/ServerProfile.h"
#include "core/SoftEtherRpcClient.h"

// Dialog for managing server-level Local Bridges between Virtual HUBs and physical NICs or Linux tap devices.
class LocalBridgeDialog : public QDialog
{
    Q_OBJECT

public:
    explicit LocalBridgeDialog(SoftEtherRpcClient *client,
                               const ServerProfile &profile,
                               const QList<HubSummary> &hubs,
                               QWidget *parent = nullptr);

private slots:
    void refreshAll();
    void updateControlStates();
    void onAddBridge();
    void onDeleteBridge();

private:
    SoftEtherRpcClient *m_client = nullptr;
    ServerProfile       m_profile;

    // Active bridges table
    QTableWidget *m_bridgeTable = nullptr;
    QPushButton  *m_deleteBtn   = nullptr;

    // New bridge configuration controls
    QComboBox    *m_hubCombo    = nullptr;
    QRadioButton *m_nicRadio    = nullptr;
    QRadioButton *m_tapRadio    = nullptr;
    QComboBox    *m_nicCombo    = nullptr;
    QLineEdit    *m_tapEdit     = nullptr;
    QPushButton  *m_addBtn      = nullptr;

    // Footer status label
    QLabel *m_statusLabel = nullptr;
};
