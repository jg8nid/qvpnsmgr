// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "ProtocolSettingsDialog.h"
#include "PasswordEdit.h"
#include "RpcStatus.h"

#include <QAbstractItemView>
#include <QByteArray>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIODevice>
#include <QList>
#include <QMessageBox>
#include <QString>
#include <QStringList>
#include <QTabWidget>
#include <QVBoxLayout>
#include <QVariant>
#include <QWidget>

namespace
{
    // Standard SoftEther VPN 4.44 / OpenSSL cipher suites in default preference order
    const QStringList &defaultCipherCandidates()
    {
        static const QStringList list = {
            QStringLiteral("TLS_AES_256_GCM_SHA384"),
            QStringLiteral("TLS_CHACHA20_POLY1305_SHA256"),
            QStringLiteral("TLS_AES_128_GCM_SHA256"),
            QStringLiteral("ECDHE-RSA-AES256-GCM-SHA384"),
            QStringLiteral("ECDHE-ECDSA-AES256-GCM-SHA384"),
            QStringLiteral("ECDHE-RSA-CHACHA20-POLY1305"),
            QStringLiteral("ECDHE-ECDSA-CHACHA20-POLY1305"),
            QStringLiteral("ECDHE-RSA-AES128-GCM-SHA256"),
            QStringLiteral("ECDHE-ECDSA-AES128-GCM-SHA256"),
            QStringLiteral("DHE-RSA-AES256-GCM-SHA384"),
            QStringLiteral("DHE-RSA-AES128-GCM-SHA256"),
            QStringLiteral("ECDHE-RSA-AES256-SHA384"),
            QStringLiteral("ECDHE-RSA-AES128-SHA256"),
            QStringLiteral("ECDHE-RSA-AES256-SHA"),
            QStringLiteral("ECDHE-RSA-AES128-SHA"),
            QStringLiteral("AES256-GCM-SHA384"),
            QStringLiteral("AES128-GCM-SHA256"),
            QStringLiteral("AES256-SHA256"),
            QStringLiteral("AES128-SHA256"),
            QStringLiteral("AES256-SHA"),
            QStringLiteral("AES128-SHA"),
            QStringLiteral("DES-CBC3-SHA"),
            QStringLiteral("RC4-SHA"),
            QStringLiteral("RC4-MD5")};
        return list;
    }
} // namespace

// --- Constructor & UI Initialization ---

ProtocolSettingsDialog::ProtocolSettingsDialog(SoftEtherRpcClient *client,
                                               const ServerProfile &profile,
                                               const QList<HubSummary> &hubs,
                                               QWidget *parent)
    : QDialog(parent), m_client(client), m_profile(profile)
{
    setWindowTitle(tr("VPN Protocol Settings - %1").arg(m_profile.name));
    resize(660, 460);

    auto *mainLayout = new QVBoxLayout(this);
    auto *tabs = new QTabWidget();

    // --- Tab 1: TCP Listeners (Native) ---
    auto *listenerTab = new QWidget();
    auto *listenerLayout = new QVBoxLayout(listenerTab);

    listenerLayout->addWidget(new QLabel(
        tr("Configure TCP ports for SoftEther Native VPN, JSON-RPC Admin API, and MS-SSTP.\n"
           "Disable or delete port 443 if a web server (e.g. Apache/Nginx) uses it on this host.")));

    m_listenerTable = new QTableWidget(0, 2);
    m_listenerTable->setHorizontalHeaderLabels({tr("TCP Port"), tr("Status")});
    m_listenerTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_listenerTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_listenerTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_listenerTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_listenerTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    connect(m_listenerTable, &QTableWidget::itemSelectionChanged,
        this, &ProtocolSettingsDialog::updateControlStates);
    listenerLayout->addWidget(m_listenerTable);

    auto *listenerCtrlRow = new QHBoxLayout();
    m_newPortSpin = new QSpinBox();
    m_newPortSpin->setRange(1, 65535);
    m_newPortSpin->setValue(5555);

    m_addListenerBtn = new QPushButton(tr("Add Port"));
    m_toggleListenerBtn = new QPushButton(tr("Start / Stop"));
    m_deleteListenerBtn = new QPushButton(tr("Delete"));

    connect(m_addListenerBtn, &QPushButton::clicked, this, &ProtocolSettingsDialog::onAddListener);
    connect(m_toggleListenerBtn, &QPushButton::clicked,
        this, &ProtocolSettingsDialog::onToggleListener);
    connect(m_deleteListenerBtn, &QPushButton::clicked,
        this, &ProtocolSettingsDialog::onDeleteListener);

    listenerCtrlRow->addWidget(new QLabel(tr("Port:")));
    listenerCtrlRow->addWidget(m_newPortSpin);
    listenerCtrlRow->addWidget(m_addListenerBtn);
    listenerCtrlRow->addSpacing(12);
    listenerCtrlRow->addWidget(m_toggleListenerBtn);
    listenerCtrlRow->addWidget(m_deleteListenerBtn);
    listenerCtrlRow->addStretch();
    listenerLayout->addLayout(listenerCtrlRow);

    tabs->addTab(listenerTab, tr("TCP Listeners (Native)"));

    // --- Tab 2: OpenVPN / MS-SSTP ---
    auto *ovpnTab = new QWidget();
    auto *ovpnLayout = new QVBoxLayout(ovpnTab);

    auto *ovpnBox = new QGroupBox(tr("OpenVPN Clone Server Function"));
    auto *ovpnForm = new QFormLayout(ovpnBox);

    m_enableOpenVpnCheck = new QCheckBox(tr("Enable OpenVPN Clone Server"));
    m_openVpnPortsEdit = new QLineEdit();
    m_openVpnPortsEdit->setPlaceholderText(tr("e.g. 1194 (comma-separated for multiple UDP ports)"));

    m_downloadOvpnBtn = new QPushButton(tr("Generate Sample .ovpn Config (.zip)..."));
    connect(m_downloadOvpnBtn, &QPushButton::clicked,
        this, &ProtocolSettingsDialog::onDownloadOvpn);

    ovpnForm->addRow(QString(), m_enableOpenVpnCheck);
    ovpnForm->addRow(tr("UDP Port List:"), m_openVpnPortsEdit);
    ovpnForm->addRow(QString(), m_downloadOvpnBtn);
    ovpnLayout->addWidget(ovpnBox);

    auto *sstpBox = new QGroupBox(tr("MS-SSTP Clone Server Function"));
    auto *sstpLayout = new QVBoxLayout(sstpBox);
    m_enableSstpCheck = new QCheckBox(tr("Enable MS-SSTP VPN Server (uses HTTPS listener ports)"));
    sstpLayout->addWidget(m_enableSstpCheck);
    ovpnLayout->addWidget(sstpBox);

    ovpnLayout->addStretch();

    auto *ovpnSaveRow = new QHBoxLayout();
    ovpnSaveRow->addStretch();
    m_saveOpenVpnBtn = new QPushButton(tr("Save OpenVPN / MS-SSTP Settings"));
    connect(m_saveOpenVpnBtn, &QPushButton::clicked,
        this, &ProtocolSettingsDialog::onSaveOpenVpnSstp);
    ovpnSaveRow->addWidget(m_saveOpenVpnBtn);
    ovpnLayout->addLayout(ovpnSaveRow);

    connect(m_enableOpenVpnCheck, &QCheckBox::toggled,
        this, &ProtocolSettingsDialog::updateControlStates);
    tabs->addTab(ovpnTab, tr("OpenVPN / MS-SSTP"));

    // --- Tab 3: L2TP / IPsec / EtherIP ---
    auto *ipsecTab = new QWidget();
    auto *ipsecLayout = new QVBoxLayout(ipsecTab);

    auto *ipsecBox = new QGroupBox(tr("IPsec / L2TP / EtherIP Server Functions"));
    auto *ipsecForm = new QFormLayout(ipsecBox);

    m_l2tpIpsecCheck = new QCheckBox(tr("Enable L2TP over IPsec (for Windows / macOS / iOS / Android)"));
    m_l2tpRawCheck = new QCheckBox(tr("Enable Raw L2TP without Encryption"));
    m_etherIpCheck = new QCheckBox(tr("Enable EtherIP / L2TPv3 over IPsec"));

    m_ipsecSecretEdit = new PasswordEdit();
    m_ipsecSecretEdit->setPlaceholderText(tr("Pre-Shared Key (PSK), e.g. vpn"));

    m_defaultHubCombo = new QComboBox();
    m_defaultHubCombo->addItem(tr("(None)"), QString());
    for (const auto &h : hubs)
    {
        m_defaultHubCombo->addItem(h.hubName, h.hubName);
    }

    ipsecForm->addRow(QString(), m_l2tpIpsecCheck);
    ipsecForm->addRow(QString(), m_l2tpRawCheck);
    ipsecForm->addRow(QString(), m_etherIpCheck);
    ipsecForm->addRow(tr("IPsec Pre-Shared Key:"), m_ipsecSecretEdit);
    ipsecForm->addRow(tr("Default Virtual HUB:"), m_defaultHubCombo);
    ipsecLayout->addWidget(ipsecBox);

    ipsecLayout->addStretch();

    auto *ipsecSaveRow = new QHBoxLayout();
    ipsecSaveRow->addStretch();
    m_saveIpsecBtn = new QPushButton(tr("Save L2TP / IPsec Settings"));
    connect(m_saveIpsecBtn, &QPushButton::clicked, this, &ProtocolSettingsDialog::onSaveIPsec);
    ipsecSaveRow->addWidget(m_saveIpsecBtn);
    ipsecLayout->addLayout(ipsecSaveRow);

    tabs->addTab(ipsecTab, tr("L2TP / IPsec"));

    // --- Tab 4: Cipher & Special Listeners ---
    auto *advTab = new QWidget();
    auto *advLayout = new QVBoxLayout(advTab);

    auto *cipherBox = new QGroupBox(tr("Encryption Algorithm (TLS Cipher Suite)"));
    auto *cipherLayout = new QFormLayout(cipherBox);

    cipherLayout->addRow(new QLabel(
        tr("Select the encryption algorithm used for SSL-VPN communication. "
           "Clients connecting to this server will use this algorithm.")));

    m_cipherCombo = new QComboBox();
    // SoftEther standard ciphers (add commonly supported ones; unknown current will be added dynamically)
    m_cipherCombo->addItems({
        QStringLiteral("AES256-SHA"),
        QStringLiteral("AES128-SHA"),
        QStringLiteral("AES256-GCM-SHA384"),
        QStringLiteral("AES128-GCM-SHA256"),
        QStringLiteral("ECDHE-RSA-AES256-GCM-SHA384"),
        QStringLiteral("ECDHE-RSA-AES128-GCM-SHA256"),
        QStringLiteral("DHE-RSA-AES256-SHA"),
        QStringLiteral("DHE-RSA-AES128-SHA"),
        QStringLiteral("DES-CBC3-SHA"),
        QStringLiteral("RC4-SHA"),
        QStringLiteral("RC4-MD5")
    });
    m_cipherCombo->setEditable(true); // Allow custom OpenSSL cipher strings if needed

    cipherLayout->addRow(tr("Encryption Algorithm:"), m_cipherCombo);

    auto *cipherBtnRow = new QHBoxLayout();
    cipherBtnRow->addStretch();
    m_saveCipherBtn = new QPushButton(tr("Save Cipher"));
    m_saveCipherBtn->setEnabled(false);
    connect(m_saveCipherBtn, &QPushButton::clicked, this, &ProtocolSettingsDialog::onSaveCipher);
    cipherBtnRow->addWidget(m_saveCipherBtn);
    cipherLayout->addRow(QString(), cipherBtnRow);

    advLayout->addWidget(cipherBox);

    auto *specialBox = new QGroupBox(tr("Special Listeners (VPN over ICMP / DNS)"));
    auto *specialLayout = new QVBoxLayout(specialBox);
    m_vpnOverIcmpCheck = new QCheckBox(tr("Enable VPN over ICMP Listener (Ping tunneling)"));
    m_vpnOverDnsCheck = new QCheckBox(tr("Enable VPN over DNS Listener (UDP Port 53 tunneling)"));

    auto *specialBtnRow = new QHBoxLayout();
    specialBtnRow->addStretch();
    m_saveSpecialListenerBtn = new QPushButton(tr("Save Special Listeners"));
    m_saveSpecialListenerBtn->setEnabled(false);
    connect(m_saveSpecialListenerBtn, &QPushButton::clicked,
        this, &ProtocolSettingsDialog::onSaveSpecialListener);
    specialBtnRow->addWidget(m_saveSpecialListenerBtn);

    specialLayout->addWidget(m_vpnOverIcmpCheck);
    specialLayout->addWidget(m_vpnOverDnsCheck);
    specialLayout->addLayout(specialBtnRow);
    advLayout->addWidget(specialBox);

    advLayout->addStretch();
    tabs->addTab(advTab, tr("Cipher && Special Listeners"));

    mainLayout->addWidget(tabs);

    // Bottom status & close
    auto *bottomRow = new QHBoxLayout();
    m_statusLabel = new DialogStatus(this);
    m_statusLabel->follow(tabs);
    m_statusLabel->showProgress(tr("Loading protocol settings..."));
    bottomRow->addWidget(m_statusLabel, 1);
    auto *closeBtn = new QPushButton(tr("Close"));
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    bottomRow->addWidget(closeBtn);
    mainLayout->addLayout(bottomRow);

    // RPC signal connections
    connect(m_client, &SoftEtherRpcClient::openVpnSstpConfigReceived, this,
        [this](const QString &profileId, const OpenVpnSstpConfig &cfg)
        {
            if (profileId != m_profile.id)
                return;

            m_lastOpenVpnConfig = cfg;
            m_enableOpenVpnCheck->setChecked(cfg.enableOpenVpn);
            m_openVpnPortsEdit->setText(cfg.openVpnPortList);
            m_enableSstpCheck->setChecked(cfg.enableSstp);
            updateControlStates();
        });

    connect(m_client, &SoftEtherRpcClient::openVpnSstpConfigSaved, this,
        [this](const QString &profileId)
        {
            if (profileId != m_profile.id)
                return;

            m_statusLabel->showMessage(tr("OpenVPN / MS-SSTP settings saved."), m_saveOpenVpnBtn);
            m_client->fetchOpenVpnSstpConfig(m_profile);
        });

    connect(m_client, &SoftEtherRpcClient::openVpnConfigZipReady, this,
        [this](const QString &profileId, const QByteArray &zipData)
        {
            if (profileId != m_profile.id)
                return;

            m_statusLabel->finishProgress(tr("Generating OpenVPN sample configuration..."));
            if (zipData.isEmpty())
            {
                QMessageBox::warning(this, tr("Error"), tr("Server returned empty OpenVPN configuration data."));
                return;
            }

            const QString defaultName = QString("%1_openvpn_config.zip").arg(m_profile.host);
            const QString filePath    = QFileDialog::getSaveFileName(
                this,
                tr("Save OpenVPN Sample Configuration ZIP"),
                defaultName,
                tr("ZIP Archive (*.zip)"));

            if (filePath.isEmpty())
                return;

            QFile f(filePath);
            if (f.open(QIODevice::WriteOnly))
            {
                f.write(zipData);
                f.close();
                m_statusLabel->showMessage(tr("Saved OpenVPN sample config to %1").arg(filePath), m_saveOpenVpnBtn);
            }
            else
            {
                QMessageBox::critical(this, tr("File Error"), tr("Failed to write file: %1").arg(f.errorString()));
            }
        });

    connect(m_client, &SoftEtherRpcClient::ipsecServicesReceived, this,
        [this](const QString &profileId, const IPsecServicesConfig &cfg)
        {
            if (profileId != m_profile.id)
                return;

            m_l2tpIpsecCheck->setChecked(cfg.l2tpIpsec);
            m_l2tpRawCheck->setChecked(cfg.l2tpRaw);
            m_etherIpCheck->setChecked(cfg.etherIpIpsec);
            m_ipsecSecretEdit->setText(cfg.ipsecSecret);

            const int idx = m_defaultHubCombo->findData(cfg.l2tpDefaultHub);
            m_defaultHubCombo->setCurrentIndex(idx >= 0 ? idx : 0);
        });

    connect(m_client, &SoftEtherRpcClient::ipsecServicesSaved, this,
        [this](const QString &profileId)
        {
            if (profileId != m_profile.id)
                return;

            m_statusLabel->showMessage(tr("L2TP / IPsec settings saved."), m_saveIpsecBtn);
            m_client->fetchIPsecServices(m_profile);
        });

    connect(m_client, &SoftEtherRpcClient::enumListenerReceived, this,
        [this](const QString &profileId, const QList<ListenerInfo> &listeners)
        {
            if (profileId != m_profile.id)
                return;

            m_statusLabel->finishProgress(tr("Loading protocol settings..."));
            m_listenerTable->setRowCount(listeners.size());
            for (int row = 0; row < listeners.size(); ++row)
            {
                const auto &l     = listeners[row];
                QString statusStr = tr("Stopped");
                if (l.enabled && l.error)
                    statusStr = tr("Error (Port in use or bind failed)");
                else if (l.enabled && l.port == static_cast<quint32>(m_profile.port))
                    statusStr = tr("Listening (Current Admin Connection)");
                else if (l.enabled)
                    statusStr = tr("Listening");

                auto *portItem = new QTableWidgetItem(QString::number(l.port));
                portItem->setData(Qt::UserRole, l.port);
                portItem->setData(Qt::UserRole + 1, l.enabled);

                m_listenerTable->setItem(row, 0, portItem);
                m_listenerTable->setItem(row, 1, new QTableWidgetItem(statusStr));
            }
            updateControlStates();
        });

    connect(m_client, &SoftEtherRpcClient::listenerOperationSucceeded, this,
        [this](const QString &profileId, const QString &message)
        {
            if (profileId != m_profile.id)
                return;

            m_statusLabel->showMessage(message, m_listenerTable);
            m_client->fetchEnumListener(m_profile);
        });

    connect(m_client, &SoftEtherRpcClient::serverCipherReceived, this,
        [this](const QString &profileId, const QString &cipherString)
        {
            if (profileId != m_profile.id)
                return;

            const QString activeCipher = cipherString.trimmed();
            int idx = m_cipherCombo->findText(activeCipher, Qt::MatchExactly);
            if (idx < 0 && !activeCipher.isEmpty())
            {
                m_cipherCombo->insertItem(0, activeCipher);
                idx = 0;
            }
            m_cipherCombo->setCurrentIndex(idx >= 0 ? idx : 0);

            m_saveCipherBtn->setEnabled(true);
        });

    connect(m_client, &SoftEtherRpcClient::serverCipherSaved, this,
        [this](const QString &profileId)
        {
            if (profileId != m_profile.id)
                return;

            m_statusLabel->showMessage(tr("Server encryption cipher list saved."), m_cipherCombo);
            m_client->fetchServerCipher(m_profile);
        });

    connect(m_client, &SoftEtherRpcClient::specialListenerReceived, this,
        [this](const QString &profileId, const SpecialListenerInfo &info)
        {
            if (profileId != m_profile.id)
                return;

            m_vpnOverIcmpCheck->setChecked(info.vpnOverIcmp);
            m_vpnOverDnsCheck->setChecked(info.vpnOverDns);
            m_saveSpecialListenerBtn->setEnabled(true);
        });

    connect(m_client, &SoftEtherRpcClient::specialListenerSaved, this,
        [this](const QString &profileId)
        {
            if (profileId != m_profile.id)
                return;

            m_statusLabel->showMessage(tr("Special listener settings saved."), m_cipherCombo);
            m_client->fetchSpecialListener(m_profile);
        });

    updateControlStates();
    watchRpcStatus(m_client, m_profile.id, m_statusLabel,
        {"GetOpenVpnSstpConfig", "SetOpenVpnSstpConfig", "MakeOpenVpnConfigFile"}, m_saveOpenVpnBtn);
    watchRpcStatus(m_client, m_profile.id, m_statusLabel,
        {"GetIPsecServices", "SetIPsecServices"}, m_saveIpsecBtn);
    watchRpcStatus(m_client, m_profile.id, m_statusLabel,
        {"EnumListener", "CreateListener", "DeleteListener", "EnableListener"}, m_listenerTable);
    watchRpcStatus(m_client, m_profile.id, m_statusLabel,
        {"GetSpecialListener", "SetSpecialListener", "GetServerCipher", "SetServerCipher"}, m_cipherCombo);
    m_client->fetchEnumListener(m_profile);
    m_client->fetchOpenVpnSstpConfig(m_profile);
    m_client->fetchIPsecServices(m_profile);
    m_client->fetchServerCipher(m_profile);
    m_client->fetchSpecialListener(m_profile);
}

// --- Common State & Selection Helpers ---

void ProtocolSettingsDialog::updateControlStates()
{
    const bool ovpnEnabled = m_enableOpenVpnCheck->isChecked();
    m_openVpnPortsEdit->setEnabled(ovpnEnabled);
    m_downloadOvpnBtn->setEnabled(ovpnEnabled);

    const bool hasListener = (selectedListenerPort() > 0);
    m_toggleListenerBtn->setEnabled(hasListener);
    m_deleteListenerBtn->setEnabled(hasListener);
}

quint32 ProtocolSettingsDialog::selectedListenerPort() const
{
    const int row = m_listenerTable->currentRow();
    if (row < 0)
        return 0;
    auto *item = m_listenerTable->item(row, 0);
    return item ? item->data(Qt::UserRole).toUInt() : 0;
}

bool ProtocolSettingsDialog::selectedListenerEnabled() const
{
    const int row = m_listenerTable->currentRow();
    if (row < 0)
        return false;
    auto *item = m_listenerTable->item(row, 0);
    return item ? item->data(Qt::UserRole + 1).toBool() : false;
}

// --- OpenVPN / MS-SSTP Slots ---

void ProtocolSettingsDialog::onSaveOpenVpnSstp()
{
    OpenVpnSstpConfig cfg = m_lastOpenVpnConfig;
    cfg.enableOpenVpn = m_enableOpenVpnCheck->isChecked();
    cfg.openVpnPortList = m_openVpnPortsEdit->text().trimmed();
    cfg.enableSstp = m_enableSstpCheck->isChecked();

    if (cfg.enableOpenVpn && cfg.openVpnPortList.isEmpty())
    {
        QMessageBox::warning(this, tr("Input Error"), tr("Please specify at least one UDP port for OpenVPN."));
        return;
    }

    m_statusLabel->showProgress(tr("Saving OpenVPN / MS-SSTP settings..."));
    m_client->saveOpenVpnSstpConfig(m_profile, cfg);
}

void ProtocolSettingsDialog::onDownloadOvpn()
{
    m_statusLabel->showProgress(tr("Generating OpenVPN sample configuration..."));
    m_client->makeOpenVpnConfigFile(m_profile);
}

// --- L2TP / IPsec / EtherIP Slots ---

void ProtocolSettingsDialog::onSaveIPsec()
{
    IPsecServicesConfig cfg;
    cfg.l2tpIpsec = m_l2tpIpsecCheck->isChecked();
    cfg.l2tpRaw = m_l2tpRawCheck->isChecked();
    cfg.etherIpIpsec = m_etherIpCheck->isChecked();
    cfg.ipsecSecret = m_ipsecSecretEdit->text();
    cfg.l2tpDefaultHub = m_defaultHubCombo->currentData().toString();

    if ((cfg.l2tpIpsec || cfg.etherIpIpsec) && cfg.ipsecSecret.isEmpty())
    {
        QMessageBox::warning(this, tr("Input Error"), tr("Please enter an IPsec Pre-Shared Key (PSK)."));
        return;
    }

    m_statusLabel->showProgress(tr("Saving L2TP / IPsec settings..."));
    m_client->saveIPsecServices(m_profile, cfg);
}

// --- TCP Listener Slots ---

void ProtocolSettingsDialog::onAddListener()
{
    const quint32 port = static_cast<quint32>(m_newPortSpin->value());
    m_client->createListener(m_profile, port, true);
}

void ProtocolSettingsDialog::onToggleListener()
{
    const quint32 port = selectedListenerPort();
    if (port == 0)
        return;

    const bool nextState = !selectedListenerEnabled();
    if (!nextState && port == static_cast<quint32>(m_profile.port))
    {
        if (QMessageBox::warning(this, tr("Warning"),
                                 tr("Port %1 is currently used for this admin connection. "
                                    "Stopping it may disconnect your management session. Continue?")
                                     .arg(port),
                                 QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        {
            return;
        }
    }
    m_client->setListenerEnabled(m_profile, port, nextState);
}

void ProtocolSettingsDialog::onDeleteListener()
{
    const quint32 port = selectedListenerPort();
    if (port == 0)
        return;

    if (port == static_cast<quint32>(m_profile.port))
    {
        if (QMessageBox::warning(this, tr("Critical Warning"),
                                 tr("Port %1 is currently used for this admin connection!\n"
                                    "Deleting it will immediately lock you out of this port.\n\n"
                                    "Are you sure you want to delete it?")
                                     .arg(port),
                                 QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        {
            return;
        }
    }
    else
    {
        if (QMessageBox::warning(this, tr("Confirm Delete"),
                                 tr("Delete TCP listener on port %1?").arg(port),
                                 QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        {
            return;
        }
    }

    m_client->deleteListener(m_profile, port);
}

// --- Cipher & Special Listener Slots ---

void ProtocolSettingsDialog::onSaveCipher()
{
    const QString cipher = m_cipherCombo->currentText().trimmed();
    if (cipher.isEmpty())
    {
        QMessageBox::warning(this, tr("Input Error"), tr("Encryption algorithm cannot be empty."));
        return;
    }

    m_statusLabel->showProgress(tr("Saving encryption cipher..."));
    m_client->saveServerCipher(m_profile, cipher);
}

void ProtocolSettingsDialog::onSaveSpecialListener()
{
    SpecialListenerInfo info;
    info.vpnOverIcmp = m_vpnOverIcmpCheck->isChecked();
    info.vpnOverDns = m_vpnOverDnsCheck->isChecked();

    m_statusLabel->showProgress(tr("Saving special listener settings..."));
    m_client->saveSpecialListener(m_profile, info);
}
