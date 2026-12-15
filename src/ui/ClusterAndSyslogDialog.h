// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include "DialogStatus.h"
#include "core/ServerProfile.h"
#include "core/SoftEtherRpcClient.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QRadioButton>
#include <QSpinBox>
#include <QTableWidget>

// Dialog for configuring server-wide clustering (VPN Server Farm) and Syslog forwarding.
class ClusterAndSyslogDialog : public QDialog
{
    Q_OBJECT

public:
    explicit ClusterAndSyslogDialog(SoftEtherRpcClient *client,
                                    const ServerProfile &profile,
                                    const ServerCapabilities &caps,
                                    QWidget *parent = nullptr);

private slots:
    // --- Clustering Tab Slots ---
    void updateClusterControlStates();
    void onSaveFarmSetting();
    void onRefreshClusterStatus();

    // --- Syslog Tab Slots ---
    void updateSyslogControlStates();
    void onSaveSysLog();

private:
    SoftEtherRpcClient *m_client = nullptr;
    ServerProfile m_profile;

    // --- Clustering Tab Widgets ---
    QRadioButton *m_standaloneRadio = nullptr;
    QRadioButton *m_controllerRadio = nullptr;
    QRadioButton *m_memberRadio = nullptr;

    QLineEdit *m_publicIpEdit = nullptr;
    QLineEdit *m_ctrlPortsEdit = nullptr;
    QSpinBox *m_weightSpin = nullptr;
    QCheckBox *m_controllerOnlyCheck = nullptr;

    QLineEdit *m_ctrlHostEdit = nullptr;
    QSpinBox *m_ctrlPortSpin = nullptr;
    QLineEdit *m_memberPassEdit = nullptr;

    QPushButton *m_saveClusterBtn = nullptr;
    QPushButton *m_refreshClusterBtn = nullptr;
    QLabel *m_memberConnStatusLabel = nullptr;
    QTableWidget *m_memberTable = nullptr;

    // --- Syslog Tab Widgets ---
    QComboBox *m_syslogTypeCombo = nullptr;
    QLineEdit *m_syslogHostEdit = nullptr;
    QSpinBox *m_syslogPortSpin = nullptr;
    QPushButton *m_saveSyslogBtn = nullptr;

    DialogStatus *m_statusLabel = nullptr;
};
