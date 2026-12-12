// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QSpinBox>
#include <QTableWidget>

#include "core/ServerProfile.h"
#include "core/SoftEtherRpcClient.h"

// Dialog for configuring server-wide VPN protocols (OpenVPN, MS-SSTP, L2TP/IPsec, EtherIP) and TCP listeners.
class ProtocolSettingsDialog : public QDialog
{
    Q_OBJECT

public:
    explicit ProtocolSettingsDialog(SoftEtherRpcClient *client,
                                    const ServerProfile &profile,
                                    const QList<HubSummary> &hubs,
                                    QWidget *parent = nullptr);

                                    private slots:
    void updateControlStates();

    // OpenVPN / MS-SSTP
    void onSaveOpenVpnSstp();
    void onDownloadOvpn();

    // L2TP / IPsec / EtherIP
    void onSaveIPsec();

    // TCP Listeners
    void onAddListener();
    void onToggleListener();
    void onDeleteListener();

    // Cipher & Special Listeners
    void onSaveCipher();
    void onSaveSpecialListener();

private:
    quint32 selectedListenerPort() const;
    bool selectedListenerEnabled() const;

    SoftEtherRpcClient *m_client = nullptr;
    ServerProfile m_profile;
    OpenVpnSstpConfig m_lastOpenVpnConfig;

    // OpenVPN / MS-SSTP widgets
    QCheckBox *m_enableOpenVpnCheck = nullptr;
    QLineEdit *m_openVpnPortsEdit = nullptr;
    QCheckBox *m_enableSstpCheck = nullptr;
    QPushButton *m_downloadOvpnBtn = nullptr;
    QPushButton *m_saveOpenVpnBtn = nullptr;

    // L2TP / IPsec widgets
    QCheckBox *m_l2tpIpsecCheck = nullptr;
    QCheckBox *m_l2tpRawCheck = nullptr;
    QCheckBox *m_etherIpCheck = nullptr;
    QLineEdit *m_ipsecSecretEdit = nullptr;
    QComboBox *m_defaultHubCombo = nullptr;
    QPushButton *m_saveIpsecBtn = nullptr;

    // TCP Listener widgets
    QTableWidget *m_listenerTable = nullptr;
    QSpinBox *m_newPortSpin = nullptr;
    QPushButton *m_addListenerBtn = nullptr;
    QPushButton *m_toggleListenerBtn = nullptr;
    QPushButton *m_deleteListenerBtn = nullptr;

    // Footer status label
    QLabel *m_statusLabel = nullptr;

    // Cipher & Special Listener widgets
    QComboBox *m_cipherCombo = nullptr;
    QPushButton *m_saveCipherBtn = nullptr;

    QCheckBox *m_vpnOverIcmpCheck = nullptr;
    QCheckBox *m_vpnOverDnsCheck = nullptr;
    QPushButton *m_saveSpecialListenerBtn = nullptr;
};
