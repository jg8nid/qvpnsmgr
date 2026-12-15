// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include "DialogStatus.h"
#include "core/ServerProfile.h"
#include "core/SoftEtherRpcClient.h"

#include <QCheckBox>
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSslCertificate>

// Dialog for managing the server's TLS certificate, Dynamic DNS and VPN Azure.
class ServerCertAndDdnsDialog : public QDialog
{
    Q_OBJECT

public:
    explicit ServerCertAndDdnsDialog(SoftEtherRpcClient *client,
                                     const ServerProfile &profile,
                                     QWidget *parent = nullptr);

private slots:
    // --- Server certificate Operations ---
    void onExportCert();
    void onImportCert();
    void onRegenerateCert();

    // --- Dynamic DNS Operations ---
    void onChangeDDnsHostname();

    // --- VPN Azure Operations ---
    void onApplyAzureSettings();

private:
    void refreshAzureStatus();
    void refreshDdnsStatus();
    void updateRefreshButton();
    void showAzureUnavailable(const QString &message);
    void updateAzureHostname();

    SoftEtherRpcClient *m_client = nullptr;
    ServerProfile m_profile;
    QSslCertificate m_currentCert;

    // --- Certificate Tab Widgets ---
    QLabel *m_certDetailLabel = nullptr;
    QPushButton *m_exportCertBtn = nullptr;

    // --- DDNS Tab Widgets ---
    QLabel *m_ddnsFqdnLabel = nullptr;
    QLabel *m_ddnsIpv4Label = nullptr;
    QLabel *m_ddnsIpv6Label = nullptr;
    QLineEdit *m_ddnsNewHostEdit = nullptr;
    QLabel *m_ddnsSuffixLabel = nullptr;
    QPushButton *m_changeHostBtn = nullptr;

    // --- Footer Status Label ---
    DialogStatus *m_statusLabel = nullptr;

    // --- VPN Azure Tab Widgets ---
    QCheckBox *m_azureEnableCheck = nullptr;
    QLabel *m_azureConnStatusLabel = nullptr;
    QLabel *m_azureHostLabel = nullptr;
    QPushButton *m_azureApplyBtn = nullptr;
    QPushButton *m_azureRefreshBtn = nullptr;
    bool m_azureEnabled = false;
    bool m_azurePending = false;
    bool m_ddnsPending = false;
    QString m_ddnsHostName;
};
