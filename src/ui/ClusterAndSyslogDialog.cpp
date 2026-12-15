// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "ClusterAndSyslogDialog.h"
#include "PasswordEdit.h"
#include "RpcStatus.h"

#include <QAbstractItemView>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QList>
#include <QMessageBox>
#include <QString>
#include <QStringList>
#include <QTabWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <QVariant>
#include <QWidget>

ClusterAndSyslogDialog::ClusterAndSyslogDialog(SoftEtherRpcClient *client,
                                               const ServerProfile &profile,
                                               const ServerCapabilities &caps,
                                               QWidget *parent)
    : QDialog(parent)
    , m_client(client)
    , m_profile(profile)
{
    setWindowTitle(tr("Clustering & Syslog Settings - %1").arg(profile.name));
    resize(780, 600);

    auto *mainLayout = new QVBoxLayout(this);
    auto *tabs = new QTabWidget(this);

    // --- Tab 1: Clustering (VPN Server Farm) ---
    auto *clusterTab = new QWidget(this);
    auto *clusterLayout = new QVBoxLayout(clusterTab);

    auto *modeGroup = new QGroupBox(tr("Cluster Operation Mode"), this);
    auto *modeLayout = new QHBoxLayout(modeGroup);
    m_standaloneRadio = new QRadioButton(tr("Standalone Server"), this);
    m_controllerRadio = new QRadioButton(tr("Cluster Controller"), this);
    m_memberRadio = new QRadioButton(tr("Cluster Member"), this);
    modeLayout->addWidget(m_standaloneRadio);
    modeLayout->addWidget(m_controllerRadio);
    modeLayout->addWidget(m_memberRadio);
    clusterLayout->addWidget(modeGroup);

    auto *paramGroup = new QGroupBox(tr("Cluster Parameters"), this);
    auto *paramForm = new QFormLayout(paramGroup);

    m_publicIpEdit = new QLineEdit(this);
    m_publicIpEdit->setPlaceholderText(QStringLiteral("0.0.0.0 (Auto)"));
    paramForm->addRow(tr("Public IP Address:"), m_publicIpEdit);

    m_ctrlPortsEdit = new QLineEdit(this);
    m_ctrlPortsEdit->setPlaceholderText(QStringLiteral("443, 992, 5555"));
    paramForm->addRow(tr("Controller Listening Ports:"), m_ctrlPortsEdit);

    m_weightSpin = new QSpinBox(this);
    m_weightSpin->setRange(1, 10000);
    m_weightSpin->setValue(100);
    paramForm->addRow(tr("Performance Weight:"), m_weightSpin);

    m_controllerOnlyCheck = new QCheckBox(tr("Controller Only (do not accept VPN client sessions on controller)"), this);
    paramForm->addRow(QString(), m_controllerOnlyCheck);

    m_ctrlHostEdit = new QLineEdit(this);
    m_ctrlHostEdit->setPlaceholderText(tr("controller.example.com or IP"));
    paramForm->addRow(tr("Controller Hostname / IP:"), m_ctrlHostEdit);

    m_ctrlPortSpin = new QSpinBox(this);
    m_ctrlPortSpin->setRange(1, 65535);
    m_ctrlPortSpin->setValue(443);
    paramForm->addRow(tr("Controller TCP Port:"), m_ctrlPortSpin);

    m_memberPassEdit = new PasswordEdit(this);
    m_memberPassEdit->setPlaceholderText(tr("Shared cluster password (required when switching to Controller/Member)"));
    paramForm->addRow(tr("Cluster Shared Password:"), m_memberPassEdit);

    auto *clusterBtnLayout = new QHBoxLayout();
    m_saveClusterBtn = new QPushButton(tr("Apply Cluster Settings"), this);
    m_refreshClusterBtn = new QPushButton(tr("Refresh Cluster Status"), this);
    clusterBtnLayout->addWidget(m_saveClusterBtn);
    clusterBtnLayout->addWidget(m_refreshClusterBtn);
    clusterBtnLayout->addStretch();
    paramForm->addRow(QString(), clusterBtnLayout);

    clusterLayout->addWidget(paramGroup);

    m_memberConnStatusLabel = new QLabel(tr("Cluster connection status: N/A"), this);
    clusterLayout->addWidget(m_memberConnStatusLabel);

    m_memberTable = new QTableWidget(0, 6, this);
    m_memberTable->setHorizontalHeaderLabels({tr("Role"), tr("Hostname"), tr("IP Address"), tr("Sessions"), tr("HUBs"), tr("Connected At")});
    m_memberTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    m_memberTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    clusterLayout->addWidget(m_memberTable, 1);

    tabs->addTab(clusterTab, tr("Clustering"));

    // --- Tab 2: Server Syslog Settings ---
    auto *syslogTab = new QWidget(this);
    auto *syslogLayout = new QVBoxLayout(syslogTab);

    auto *syslogGroup = new QGroupBox(tr("Syslog Forwarding Configuration"), this);
    auto *syslogForm = new QFormLayout(syslogGroup);

    m_syslogTypeCombo = new QComboBox(this);
    m_syslogTypeCombo->addItem(tr("0 - Do not send Syslog"), 0);
    m_syslogTypeCombo->addItem(tr("1 - Send Server Log only"), 1);
    m_syslogTypeCombo->addItem(tr("2 - Send Server & Virtual HUB Security Logs"), 2);
    m_syslogTypeCombo->addItem(tr("3 - Send All Logs (including Packet Logs)"), 3);
    syslogForm->addRow(tr("Syslog Mode:"), m_syslogTypeCombo);

    m_syslogHostEdit = new QLineEdit(this);
    m_syslogHostEdit->setPlaceholderText(QStringLiteral("127.0.0.1 or syslog.example.local"));
    syslogForm->addRow(tr("Syslog Server Hostname / IP:"), m_syslogHostEdit);

    m_syslogPortSpin = new QSpinBox(this);
    m_syslogPortSpin->setRange(1, 65535);
    m_syslogPortSpin->setValue(514);
    syslogForm->addRow(tr("UDP Port:"), m_syslogPortSpin);

    m_saveSyslogBtn = new QPushButton(tr("Save Syslog Settings"), this);
    syslogForm->addRow(QString(), m_saveSyslogBtn);

    if (caps.syslogUnavailable)
    {
        syslogGroup->setEnabled(false);
        syslogLayout->addWidget(new QLabel(tr("Syslog forwarding is unavailable on this server.")));
    }
    syslogLayout->addWidget(syslogGroup);
    syslogLayout->addStretch();

    tabs->addTab(syslogTab, tr("Syslog Transfer"));
    mainLayout->addWidget(tabs, 1);

    // --- Footer & Signal Wiring ---
    auto *footerLayout = new QHBoxLayout();
    m_statusLabel = new DialogStatus(this);
    m_statusLabel->follow(tabs);
    m_statusLabel->beginLoad({"GetFarmSetting", "GetSysLog", "ClusterStatus"}, false, m_refreshClusterBtn);
    auto *buttonBox = new QDialogButtonBox(QDialogButtonBox::Close, this);
    connect(buttonBox, &QDialogButtonBox::rejected, this, &QDialog::accept);
    footerLayout->addWidget(m_statusLabel, 1);
    footerLayout->addWidget(buttonBox);
    mainLayout->addLayout(footerLayout);

    connect(m_standaloneRadio, &QRadioButton::toggled,
        this, &ClusterAndSyslogDialog::updateClusterControlStates);
    connect(m_controllerRadio, &QRadioButton::toggled,
        this, &ClusterAndSyslogDialog::updateClusterControlStates);
    connect(m_memberRadio, &QRadioButton::toggled,
        this, &ClusterAndSyslogDialog::updateClusterControlStates);
    connect(m_saveClusterBtn, &QPushButton::clicked,
        this, &ClusterAndSyslogDialog::onSaveFarmSetting);
    connect(m_refreshClusterBtn, &QPushButton::clicked, this, [this] {
        m_statusLabel->beginLoad({"ClusterStatus"}, true, m_refreshClusterBtn);
        onRefreshClusterStatus();
    });

    connect(m_syslogTypeCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
        this, &ClusterAndSyslogDialog::updateSyslogControlStates);
    connect(m_saveSyslogBtn, &QPushButton::clicked, this, &ClusterAndSyslogDialog::onSaveSysLog);

    connect(m_client, &SoftEtherRpcClient::farmSettingReceived, this,
        [this](const QString &pid, const FarmSetting &s)
        {
            if (pid != m_profile.id)
            {
                return;
            }
            if (s.serverType == 1)
            {
                m_controllerRadio->setChecked(true);
            }
            else if (s.serverType == 2)
            {
                m_memberRadio->setChecked(true);
            }
            else
            {
                m_standaloneRadio->setChecked(true);
            }

            m_publicIpEdit->setText(s.publicIp);
            QStringList portStrs;
            for (quint32 p : s.controllerPorts)
            {
                portStrs.append(QString::number(p));
            }
            m_ctrlPortsEdit->setText(portStrs.join(QStringLiteral(", ")));
            m_weightSpin->setValue(static_cast<int>(s.weight > 0 ? s.weight : 100));
            m_controllerOnlyCheck->setChecked(s.controllerOnly);
            m_ctrlHostEdit->setText(s.controllerName);
            m_ctrlPortSpin->setValue(static_cast<int>(s.controllerPort > 0 ? s.controllerPort : 443));

            updateClusterControlStates();
            onRefreshClusterStatus();
            m_statusLabel->loaded("GetFarmSetting");
        });

    connect(m_client, &SoftEtherRpcClient::farmSettingSaved, this,
        [this](const QString &pid)
        {
            if (pid != m_profile.id)
            {
                return;
            }
            m_statusLabel->showMessage(
                tr("Cluster settings applied. Server engine is restarting; refreshing in 2s..."), m_saveClusterBtn);
            QTimer::singleShot(2000, this,
                [this]()
                {
                    m_client->fetchFarmSetting(m_profile);
                });
        });

    connect(m_client, &SoftEtherRpcClient::enumFarmMemberReceived, this,
        [this](const QString &pid, const QList<FarmMemberInfo> &members)
        {
            if (pid != m_profile.id)
            {
                return;
            }
            m_statusLabel->loaded("ClusterStatus");
            m_memberTable->setRowCount(members.size());
            for (int i = 0; i < members.size(); ++i)
            {
                const auto &m = members.at(i);
                m_memberTable->setItem(i, 0, new QTableWidgetItem(m.controller ? tr("Controller") : tr("Member")));
                m_memberTable->setItem(i, 1, new QTableWidgetItem(m.hostname));
                m_memberTable->setItem(i, 2, new QTableWidgetItem(m.ipAddress));
                m_memberTable->setItem(i, 3, new QTableWidgetItem(QString::number(m.numSessions)));
                m_memberTable->setItem(i, 4, new QTableWidgetItem(QString::number(m.numHubs)));
                m_memberTable->setItem(i, 5, new QTableWidgetItem(m.connectedTime));
            }
        });

    connect(m_client, &SoftEtherRpcClient::farmConnectionStatusReceived, this,
        [this](const QString &pid, const FarmConnectionStatus &st)
        {
            if (pid != m_profile.id)
            {
                return;
            }
            m_statusLabel->loaded("ClusterStatus");
            m_memberConnStatusLabel->setText(
                tr("Member Uplink: %1:%2 | State: %3 | Last Error: %4 | Connected: %5")
                    .arg(st.ipAddress)
                    .arg(st.port)
                    .arg(st.online ? tr("Online") : tr("Offline"))
                    .arg(st.lastError)
                    .arg(st.currentConnectedTime));
        });

    connect(m_client, &SoftEtherRpcClient::sysLogReceived, this,
        [this](const QString &pid, const SysLogConfig &cfg)
        {
            if (pid != m_profile.id)
            {
                return;
            }
            m_statusLabel->loaded("GetSysLog");
            const int idx = m_syslogTypeCombo->findData(static_cast<int>(cfg.saveType));
            if (idx >= 0)
            {
                m_syslogTypeCombo->setCurrentIndex(idx);
            }
            m_syslogHostEdit->setText(cfg.hostname);
            m_syslogPortSpin->setValue(static_cast<int>(cfg.port > 0 ? cfg.port : 514));
            updateSyslogControlStates();
        });

    connect(m_client, &SoftEtherRpcClient::sysLogSaved, this,
        [this](const QString &pid)
        {
            if (pid != m_profile.id)
            {
                return;
            }
            m_statusLabel->showMessage(tr("Syslog settings saved."), m_saveSyslogBtn);
        });

    connect(m_client, &SoftEtherRpcClient::rpcError, this, [this](const RpcFailure &failure) {
        if (failure.profileId == m_profile.id && (failure.method == "GetFarmSetting" ||
            failure.method == "EnumFarmMember" || failure.method == "GetFarmConnectionStatus"))
            m_statusLabel->loaded("ClusterStatus", false);
    });
    watchRpcStatus(m_client, m_profile.id, m_statusLabel,
        {"GetFarmSetting", "SetFarmSetting", "EnumFarmMember", "GetFarmConnectionStatus"},
        m_saveClusterBtn);
    watchRpcStatus(m_client, m_profile.id, m_statusLabel, {"GetSysLog", "SetSysLog"}, m_saveSyslogBtn);

    m_client->fetchFarmSetting(m_profile);
    m_client->fetchSysLog(m_profile);
}

// Enables or disables cluster parameter widgets according to the selected mode.
void ClusterAndSyslogDialog::updateClusterControlStates()
{
    const bool isCtrl = m_controllerRadio->isChecked();
    const bool isMember = m_memberRadio->isChecked();

    m_publicIpEdit->setEnabled(isCtrl || isMember);
    m_ctrlPortsEdit->setEnabled(isCtrl);
    m_weightSpin->setEnabled(isCtrl || isMember);
    m_controllerOnlyCheck->setEnabled(isCtrl);

    m_ctrlHostEdit->setEnabled(isMember);
    m_ctrlPortSpin->setEnabled(isMember);
    m_memberPassEdit->setEnabled(isCtrl || isMember);
}

// Validates and saves clustering configuration to the server.
void ClusterAndSyslogDialog::onSaveFarmSetting()
{
    FarmSetting s;
    if (m_controllerRadio->isChecked())
    {
        s.serverType = 1;
    } else if (m_memberRadio->isChecked())
    {
        s.serverType = 2;
    }
    else
    {
        s.serverType = 0;
    }

    const QStringList rawPorts = m_ctrlPortsEdit->text().split(QLatin1Char(','), Qt::SkipEmptyParts);
    for (const QString &rp : rawPorts)
    {
        bool ok = false;
        const quint32 p = rp.trimmed().toUInt(&ok);
        if (ok && p > 0 && p <= 65535)
        {
            s.controllerPorts.append(p);
        }
    }
    if (s.serverType == 1 && s.controllerPorts.isEmpty())
    {
        s.controllerPorts.append(443);
    }

    s.publicIp = m_publicIpEdit->text().trimmed();
    s.weight = static_cast<quint32>(m_weightSpin->value());
    s.controllerOnly = m_controllerOnlyCheck->isChecked();
    s.controllerName = m_ctrlHostEdit->text().trimmed();
    s.controllerPort = static_cast<quint32>(m_ctrlPortSpin->value());
    s.memberPassword = m_memberPassEdit->text();

    if (s.serverType == 2 && s.controllerName.isEmpty())
    {
        QMessageBox::warning(this, tr("Validation"), tr("Controller hostname or IP is required in Member mode."));
        return;
    }

    m_client->saveFarmSetting(m_profile, s);
}

// Refreshes member list or controller uplink status based on the active cluster mode.
void ClusterAndSyslogDialog::onRefreshClusterStatus()
{
    if (m_controllerRadio->isChecked())
    {
        m_memberConnStatusLabel->setText(tr("Mode: Cluster Controller"));
        m_client->fetchEnumFarmMember(m_profile);
    } else if (m_memberRadio->isChecked())
    {
        m_memberTable->setRowCount(0);
        m_client->fetchFarmConnectionStatus(m_profile);
    }
    else
    {
        m_memberTable->setRowCount(0);
        m_memberConnStatusLabel->setText(tr("Mode: Standalone (Clustering disabled)"));
        m_statusLabel->loaded("ClusterStatus");
    }
}

// Enables or disables Syslog host/port fields when Syslog forwarding is active.
void ClusterAndSyslogDialog::updateSyslogControlStates()
{
    const bool enabled = m_syslogTypeCombo->currentData().toInt() != 0;
    m_syslogHostEdit->setEnabled(enabled);
    m_syslogPortSpin->setEnabled(enabled);
}

// Validates and saves Syslog forwarding configuration to the server.
void ClusterAndSyslogDialog::onSaveSysLog()
{
    SysLogConfig cfg;
    cfg.saveType = static_cast<quint32>(m_syslogTypeCombo->currentData().toInt());
    cfg.hostname = m_syslogHostEdit->text().trimmed();
    cfg.port = static_cast<quint32>(m_syslogPortSpin->value());

    if (cfg.saveType != 0 && cfg.hostname.isEmpty())
    {
        QMessageBox::warning(this, tr("Validation"), tr("Please enter the Syslog server hostname or IP address."));
        return;
    }

    m_client->saveSysLog(m_profile, cfg);
}
