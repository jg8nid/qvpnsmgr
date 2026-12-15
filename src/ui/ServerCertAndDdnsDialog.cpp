// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "ServerCertAndDdnsDialog.h"
#include "RpcStatus.h"

#include <QByteArray>
#include <QCryptographicHash>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QIODevice>
#include <QInputDialog>
#include <QMessageBox>
#include <QString>
#include <QStringList>
#include <QTabWidget>
#include <QVBoxLayout>
#include <QWidget>

namespace
{
    // Formats a certificate's SHA-256 digest as colon-separated uppercase hex octets.
    QString formatCertSha256(const QSslCertificate &cert)
    {
        const QByteArray digest = cert.digest(QCryptographicHash::Sha256).toHex().toUpper();
        QStringList parts;
        for (int i = 0; i < digest.size(); i += 2)
        {
            parts << QString::fromLatin1(digest.mid(i, 2));
        }
        return parts.join(':');
    }
} // namespace

// --- Constructor & UI Initialization ---

ServerCertAndDdnsDialog::ServerCertAndDdnsDialog(SoftEtherRpcClient *client,
                                                 const ServerProfile &profile,
                                                 QWidget *parent)
    : QDialog(parent), m_client(client), m_profile(profile)
{
    setWindowTitle(tr("Server Certificate, Dynamic DNS & VPN Azure - %1").arg(m_profile.name));
    resize(660, 440);

    auto *mainLayout = new QVBoxLayout(this);
    auto *tabs = new QTabWidget();

    // --- Tab 1: Server SSL Certificate ---
    auto *certTab = new QWidget();
    auto *certLayout = new QVBoxLayout(certTab);

    auto *curCertBox = new QGroupBox(tr("Current Server X.509 Certificate"));
    auto *curCertLayout = new QVBoxLayout(curCertBox);
    m_certDetailLabel = new QLabel(tr("Loading certificate..."));
    m_certDetailLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_certDetailLabel->setWordWrap(true);
    curCertLayout->addWidget(m_certDetailLabel);

    auto *certActionRow = new QHBoxLayout();
    m_exportCertBtn = new QPushButton(tr("Export Certificate (.crt)..."));
    m_exportCertBtn->setEnabled(false);
    auto *importCertBtn = new QPushButton(tr("Import Certificate & Key..."));
    auto *regenCertBtn = new QPushButton(tr("Regenerate Self-Signed..."));

    connect(m_exportCertBtn, &QPushButton::clicked, this, &ServerCertAndDdnsDialog::onExportCert);
    connect(importCertBtn, &QPushButton::clicked, this, &ServerCertAndDdnsDialog::onImportCert);
    connect(regenCertBtn, &QPushButton::clicked, this, &ServerCertAndDdnsDialog::onRegenerateCert);

    certActionRow->addWidget(m_exportCertBtn);
    certActionRow->addWidget(importCertBtn);
    certActionRow->addWidget(regenCertBtn);
    certActionRow->addStretch();
    curCertLayout->addLayout(certActionRow);

    certLayout->addWidget(curCertBox);
    certLayout->addStretch();
    tabs->addTab(certTab, tr("Server Certificate"));

    // --- Tab 2: Dynamic DNS ---
    auto *ddnsTab = new QWidget();
    auto *ddnsLayout = new QVBoxLayout(ddnsTab);

    auto *ddnsStatusBox = new QGroupBox(tr("Dynamic DNS Client Status"));
    auto *ddnsStatusForm = new QFormLayout(ddnsStatusBox);

    m_ddnsFqdnLabel = new QLabel(tr("Loading..."));
    m_ddnsFqdnLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_ddnsIpv4Label = new QLabel("-");
    m_ddnsIpv4Label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_ddnsIpv6Label = new QLabel("-");
    m_ddnsIpv6Label->setTextInteractionFlags(Qt::TextSelectableByMouse);

    ddnsStatusForm->addRow(tr("Assigned DDNS FQDN:"), m_ddnsFqdnLabel);
    ddnsStatusForm->addRow(tr("Global IPv4 Status:"), m_ddnsIpv4Label);
    ddnsStatusForm->addRow(tr("Global IPv6 Status:"), m_ddnsIpv6Label);
    ddnsLayout->addWidget(ddnsStatusBox);

    auto *ddnsChangeBox = new QGroupBox(tr("Change Dynamic DNS Hostname"));
    auto *ddnsChangeLayout = new QHBoxLayout(ddnsChangeBox);
    m_ddnsNewHostEdit = new QLineEdit();
    m_ddnsNewHostEdit->setPlaceholderText(tr("New hostname"));
    m_ddnsSuffixLabel = new QLabel(".softether.net");
    m_changeHostBtn = new QPushButton(tr("Change Hostname"));
    connect(m_changeHostBtn, &QPushButton::clicked,
        this, &ServerCertAndDdnsDialog::onChangeDDnsHostname);

    ddnsChangeLayout->addWidget(m_ddnsNewHostEdit, 1);
    ddnsChangeLayout->addWidget(m_ddnsSuffixLabel);
    ddnsChangeLayout->addWidget(m_changeHostBtn);
    ddnsLayout->addWidget(ddnsChangeBox);

    ddnsLayout->addStretch();
    tabs->addTab(ddnsTab, tr("Dynamic DNS"));

    // --- Tab 3: VPN Azure Cloud Service ---
    auto *azureTab = new QWidget();
    auto *azureLayout = new QVBoxLayout(azureTab);

    auto *azureDescLabel = new QLabel(
        tr("VPN Azure relays VPN connections without port forwarding. "
           "It requires a standalone VPN Server with Dynamic DNS enabled. "
           "To change the VPN Azure hostname, use the Dynamic DNS tab."),
        azureTab);
    azureDescLabel->setWordWrap(true);
    azureLayout->addWidget(azureDescLabel);

    auto *azureBox = new QGroupBox(tr("VPN Azure Settings"));
    auto *azureForm = new QFormLayout(azureBox);
    azureForm->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);

    m_azureEnableCheck = new QCheckBox(tr("Enable VPN Azure Cloud Service"));
    m_azureEnableCheck->setEnabled(false);

    m_azureConnStatusLabel = new QLabel(tr("Loading..."));
    m_azureConnStatusLabel->setWordWrap(true);
    // Keep height-for-width when the server replaces the short loading text.
    auto statusPolicy = m_azureConnStatusLabel->sizePolicy();
    statusPolicy.setHorizontalPolicy(QSizePolicy::Expanding);
    statusPolicy.setVerticalPolicy(QSizePolicy::Minimum);
    m_azureConnStatusLabel->setSizePolicy(statusPolicy);
    m_azureHostLabel = new QLabel("-");
    m_azureHostLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);

    azureForm->addRow(QString(), m_azureEnableCheck);
    azureForm->addRow(tr("Relay Connection Status:"), m_azureConnStatusLabel);
    azureForm->addRow(tr("VPN Azure Hostname:"), m_azureHostLabel);

    auto *azureBtnRow = new QHBoxLayout();
    m_azureApplyBtn = new QPushButton(tr("Apply"));
    m_azureApplyBtn->setEnabled(false);
    connect(m_azureApplyBtn, &QPushButton::clicked,
        this, &ServerCertAndDdnsDialog::onApplyAzureSettings);
    m_azureRefreshBtn = new QPushButton(tr("Refresh Status"));
    connect(m_azureRefreshBtn, &QPushButton::clicked, this, [this]()
        {
            m_statusLabel->beginLoad({"GetAzureStatus", "GetDDnsClientStatus"}, true);
            refreshAzureStatus();
            refreshDdnsStatus();
        });
    connect(m_azureEnableCheck, &QCheckBox::clicked, this, [this](bool checked)
        {
            m_azureApplyBtn->setEnabled(checked != m_azureEnabled);
            updateRefreshButton();
        });
    azureBtnRow->addWidget(m_azureApplyBtn);
    azureBtnRow->addWidget(m_azureRefreshBtn);
    azureBtnRow->addStretch();
    azureForm->addRow(QString(), azureBtnRow);

    azureLayout->addWidget(azureBox);
    azureLayout->addStretch();
    tabs->addTab(azureTab, tr("VPN Azure"));

    mainLayout->addWidget(tabs);

    // Bottom status & close
    auto *bottomRow = new QHBoxLayout();
    m_statusLabel = new DialogStatus(this);
    m_statusLabel->follow(tabs);
    bottomRow->addWidget(m_statusLabel, 1);
    auto *closeBtn = new QPushButton(tr("Close"));
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    bottomRow->addWidget(closeBtn);
    mainLayout->addLayout(bottomRow);

    // RPC signal connections
    connect(m_client, &SoftEtherRpcClient::serverCertReceived, this,
        [this](const QString &profileId, const ServerCertInfo &info)
        {
            if (profileId != m_profile.id)
                return;

            m_statusLabel->finishProgress(tr("Loading..."));
            m_currentCert = QSslCertificate(info.certDer, QSsl::Der);
            if (m_currentCert.isNull())
            {
                // Fallback if server returned PEM
                m_currentCert = QSslCertificate(info.certDer, QSsl::Pem);
            }

            if (m_currentCert.isNull())
            {
                m_certDetailLabel->setText(tr("Failed to parse server certificate."));
                m_exportCertBtn->setEnabled(false);
                return;
            }

            const QString subjectCn = m_currentCert.subjectInfo(QSslCertificate::CommonName).join(", ");
            const QString issuerCn  = m_currentCert.issuerInfo(QSslCertificate::CommonName).join(", ");
            const QString validFrom = m_currentCert.effectiveDate().toString(Qt::ISODate);
            const QString validTo   = m_currentCert.expiryDate().toString(Qt::ISODate);
            const QString fp        = formatCertSha256(m_currentCert);

            m_certDetailLabel->setText(tr(
                "<b>Subject (CN):</b> %1<br>"
                "<b>Issuer (CN):</b> %2<br>"
                "<b>Valid From:</b> %3<br>"
                "<b>Valid Until:</b> %4<br>"
                "<b>SHA-256 Fingerprint:</b><br><code>%5</code>")
                .arg(subjectCn.isEmpty() ? tr("(None)") : subjectCn.toHtmlEscaped(),
                     issuerCn.isEmpty() ? tr("(None)") : issuerCn.toHtmlEscaped(),
                     validFrom.toHtmlEscaped(),
                     validTo.toHtmlEscaped(),
                     fp.toHtmlEscaped()));
            m_exportCertBtn->setEnabled(true);
        });

    connect(m_client, &SoftEtherRpcClient::serverCertUpdated, this,
        [this](const QString &profileId, const QString &message)
        {
            if (profileId != m_profile.id)
                return;

            m_statusLabel->showMessage(message, m_certDetailLabel);
            m_client->fetchServerCert(m_profile);
        });

    connect(m_client, &SoftEtherRpcClient::ddnsStatusReceived, this,
        [this](const QString &profileId, const DDnsStatusInfo &st)
        {
            if (profileId != m_profile.id)
                return;

            m_ddnsFqdnLabel->setText(QString("<b>%1</b>").arg(st.currentFqdn.toHtmlEscaped()));
            m_ddnsNewHostEdit->setEnabled(true);
            m_changeHostBtn->setEnabled(true);
            m_ddnsHostName = st.currentHostName;
            if (!m_ddnsNewHostEdit->isModified())
                m_ddnsNewHostEdit->setText(m_ddnsHostName);
            updateAzureHostname();
            if (!st.dnsSuffix.isEmpty())
                m_ddnsSuffixLabel->setText(st.dnsSuffix.startsWith('.') ? st.dnsSuffix : "." + st.dnsSuffix);

            const QString v4Text = st.currentIPv4.isEmpty()
                                       ? st.errStrIPv4
                                       : QString("%1 (%2)").arg(st.currentIPv4, st.errStrIPv4);
            const QString v6Text = st.currentIPv6.isEmpty()
                                       ? st.errStrIPv6
                                       : QString("%1 (%2)").arg(st.currentIPv6, st.errStrIPv6);

            m_ddnsIpv4Label->setText(v4Text);
            m_ddnsIpv6Label->setText(v6Text);
            m_ddnsPending = false;
            updateRefreshButton();
            m_statusLabel->loaded("GetDDnsClientStatus");
        });

    connect(m_client, &SoftEtherRpcClient::ddnsHostnameChanged, this,
        [this](const QString &profileId, const QString &message)
        {
            if (profileId != m_profile.id)
                return;

            m_statusLabel->showMessage(message, m_ddnsFqdnLabel);
            m_ddnsNewHostEdit->setModified(false);
            refreshDdnsStatus();
        });

    connect(m_client, &SoftEtherRpcClient::ddnsNotSupported, this,
        [this](const QString &profileId)
        {
            if (profileId != m_profile.id)
                return;

            m_ddnsFqdnLabel->setText(tr("<i>Disabled on server</i>"));
            m_ddnsIpv4Label->setText("-");
            m_ddnsIpv6Label->setText("-");
            m_ddnsNewHostEdit->clear();
            m_ddnsHostName.clear();
            updateAzureHostname();
            m_ddnsNewHostEdit->setEnabled(false);
            m_changeHostBtn->setEnabled(false);
            m_ddnsPending = false;
            updateRefreshButton();
            m_statusLabel->loaded("GetDDnsClientStatus");
        });

    connect(m_client, &SoftEtherRpcClient::azureStatusReceived, this,
        [this](const QString &profileId, const AzureStatusInfo &st)
        {
            if (profileId != m_profile.id)
                return;

            m_statusLabel->loaded("GetAzureStatus");
            m_azureEnabled = st.isEnabled;
            m_azureEnableCheck->setChecked(st.isEnabled);
            m_azureEnableCheck->setEnabled(true);
            m_azureApplyBtn->setEnabled(false);
            m_azurePending = false;
            updateRefreshButton();
            updateAzureHostname();

            if (!st.isEnabled)
            {
                m_azureConnStatusLabel->setText(tr("Disabled"));
            }
            else
            {
                m_azureConnStatusLabel->setText(st.isConnected
                                                    ? tr("<b>Connected to VPN Azure Cloud</b>")
                                                    : tr("Connecting / Disconnected"));
            }
        });

    connect(m_client, &SoftEtherRpcClient::azureStatusSaved, this,
        [this](const QString &profileId, bool enabled)
        {
            if (profileId != m_profile.id)
                return;

            m_statusLabel->showMessage(enabled ? tr("VPN Azure enabled.") : tr("VPN Azure disabled."), m_azureConnStatusLabel);
            refreshAzureStatus();
        });

    connect(m_client, &SoftEtherRpcClient::azureNotSupported, this,
        [this](const QString &profileId)
        {
            if (profileId != m_profile.id)
                return;

            showAzureUnavailable(tr("Unavailable. Check that the server is standalone "
                                    "and Dynamic DNS is enabled."));
            m_statusLabel->loaded("GetAzureStatus", false);
            m_statusLabel->finishProgress(tr("Updating VPN Azure settings..."));
        });

    connect(m_client, &SoftEtherRpcClient::rpcError, this,
        [this](const RpcFailure &failure)
        {
            if (failure.profileId != m_profile.id)
                return;

            m_statusLabel->loaded(failure.method, false);
            if (failure.method == "GetServerCert")
            {
                m_certDetailLabel->setText(rpcFailureSummary(failure));
                m_exportCertBtn->setEnabled(false);
            }
            if (failure.method.contains("ServerCert"))
                m_statusLabel->showMessage(rpcFailureSummary(failure), m_certDetailLabel);
            if (failure.method.contains("DDns"))
                m_statusLabel->showMessage(rpcFailureSummary(failure), m_ddnsFqdnLabel);
            if (failure.method == "GetDDnsClientStatus")
            {
                m_ddnsPending = false;
                updateRefreshButton();
                m_ddnsFqdnLabel->setText(rpcFailureSummary(failure));
                m_ddnsIpv4Label->setText("-");
                m_ddnsIpv6Label->setText("-");
                m_ddnsHostName.clear();
                updateAzureHostname();
                return;
            }
            if (failure.method != "GetAzureStatus" && failure.method != "SetAzureStatus")
                return;

            showAzureUnavailable(tr("Status unknown. Refresh to try again."));
            m_statusLabel->showMessage(tr("VPN Azure request failed."), m_azureConnStatusLabel);
        });

    m_statusLabel->showProgress(tr("Loading..."));
    m_client->fetchServerCert(m_profile);
    refreshDdnsStatus();
    refreshAzureStatus();
}

// --- Server Certificate Slots ---

void ServerCertAndDdnsDialog::onExportCert()
{
    if (m_currentCert.isNull())
        return;

    const QString defaultName = QString("%1_server.crt").arg(m_profile.host);
    const QString filePath = QFileDialog::getSaveFileName(
        this,
        tr("Save Server Certificate"),
        defaultName,
        tr("X.509 Certificate (*.crt *.pem);;All Files (*)"));

    if (filePath.isEmpty())
        return;

    QFile f(filePath);
    if (f.open(QIODevice::WriteOnly))
    {
        f.write(m_currentCert.toPem());
        f.close();
        m_statusLabel->showMessage(tr("Saved server certificate to %1").arg(filePath));
    }
    else
    {
        QMessageBox::critical(this, tr("File Error"), tr("Failed to write file: %1").arg(f.errorString()));
    }
}

void ServerCertAndDdnsDialog::onImportCert()
{
    const QString certPath = QFileDialog::getOpenFileName(
        this,
        tr("Select Server Certificate File (PEM / CRT)"),
        QString(),
        tr("Certificate Files (*.crt *.cer *.pem);;All Files (*)"));
    if (certPath.isEmpty())
        return;

    const QString keyPath = QFileDialog::getOpenFileName(
        this,
        tr("Select Matching Private Key File (PEM / KEY)"),
        QString(),
        tr("Private Key Files (*.key *.pem);;All Files (*)"));
    if (keyPath.isEmpty())
        return;

    QFile cf(certPath);
    QFile kf(keyPath);
    if (!cf.open(QIODevice::ReadOnly) || !kf.open(QIODevice::ReadOnly))
    {
        QMessageBox::critical(this, tr("File Error"), tr("Failed to read certificate or private key file."));
        return;
    }

    const QByteArray certBytes = cf.readAll();
    const QByteArray keyBytes = kf.readAll();

    // Quick local validation before sending to server
    const QSslCertificate testCert(certBytes, QSsl::Pem);
    if (testCert.isNull() && QSslCertificate(certBytes, QSsl::Der).isNull())
    {
        QMessageBox::warning(this, tr("Invalid Certificate"),
                             tr("The selected certificate file could not be parsed as valid X.509."));
        return;
    }

    m_statusLabel->showProgress(tr("Importing certificate and private key..."));
    m_client->setServerCert(m_profile, certBytes, keyBytes);
}

void ServerCertAndDdnsDialog::onRegenerateCert()
{
    bool ok = false;
    const QString cn = QInputDialog::getText(
                           this,
                           tr("Regenerate Self-Signed Certificate"),
                           tr("Common Name (CN, e.g. server FQDN):"),
                           QLineEdit::Normal,
                           m_profile.host,
                           &ok)
                           .trimmed();

    if (!ok || cn.isEmpty())
        return;

    m_statusLabel->showProgress(tr("Regenerating self-signed certificate..."));
    m_client->regenerateServerCert(m_profile, cn);
}

// --- Dynamic DNS Slots ---

void ServerCertAndDdnsDialog::onChangeDDnsHostname()
{
    const QString newHost = m_ddnsNewHostEdit->text().trimmed();
    if (newHost.isEmpty())
    {
        QMessageBox::warning(this, tr("Input Error"), tr("Please enter a DDNS hostname."));
        return;
    }

    m_statusLabel->showProgress(tr("Changing DDNS hostname..."));
    m_client->changeDDnsHostname(m_profile, newHost);
}

void ServerCertAndDdnsDialog::refreshDdnsStatus()
{
    m_ddnsPending = true;
    updateRefreshButton();
    m_client->fetchDDnsStatus(m_profile);
}

// Refresh also fetches the DDNS hostname. Neither reply alone completes it.
void ServerCertAndDdnsDialog::updateRefreshButton()
{
    m_azureRefreshBtn->setEnabled(!m_azurePending && !m_ddnsPending &&
                                  m_azureEnableCheck->isChecked() == m_azureEnabled);
}

// --- VPN Azure Slots ---

void ServerCertAndDdnsDialog::refreshAzureStatus()
{
    m_azureEnableCheck->setEnabled(false);
    m_azureApplyBtn->setEnabled(false);
    m_azurePending = true;
    updateRefreshButton();
    m_azureConnStatusLabel->setText(tr("Loading..."));
    m_client->fetchAzureStatus(m_profile);
}

void ServerCertAndDdnsDialog::showAzureUnavailable(const QString &message)
{
    m_azureEnabled = false;
    m_azureEnableCheck->setChecked(false);
    m_azureEnableCheck->setEnabled(false);
    m_azureApplyBtn->setEnabled(false);
    m_azurePending = false;
    updateRefreshButton();
    m_azureConnStatusLabel->setText(message);
    updateAzureHostname();
}

void ServerCertAndDdnsDialog::updateAzureHostname()
{
    // Azure and DDNS replies may arrive in either order.
    m_azureHostLabel->setText(m_azureEnabled && !m_ddnsHostName.isEmpty()
        ? QString("<b>%1.vpnazure.net</b>").arg(m_ddnsHostName.toHtmlEscaped())
        : QStringLiteral("-"));
}

void ServerCertAndDdnsDialog::onApplyAzureSettings()
{
    m_azureEnableCheck->setEnabled(false);
    m_azureApplyBtn->setEnabled(false);
    m_azurePending = true;
    updateRefreshButton();
    m_statusLabel->showProgress(tr("Updating VPN Azure settings..."));
    m_client->saveAzureStatus(m_profile, m_azureEnableCheck->isChecked());
}
