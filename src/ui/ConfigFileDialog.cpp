// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "ConfigFileDialog.h"

#include <QByteArray>
#include <QDate>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QIODevice>
#include <QMessageBox>
#include <QString>
#include <QVBoxLayout>
#include <QWidget>

ConfigFileDialog::ConfigFileDialog(SoftEtherRpcClient *client,
                                   const ServerProfile &profile,
                                   QWidget *parent)
    : QDialog(parent)
    , m_client(client)
    , m_profile(profile)
{
    setWindowTitle(tr("Configuration File (vpn_server.config) - %1").arg(m_profile.name));
    resize(560, 320);

    auto *mainLayout = new QVBoxLayout(this);

    // --- Download Section ---
    auto *dlBox = new QGroupBox(tr("Download Configuration File (Backup / Edit)"));
    auto *dlLayout = new QVBoxLayout(dlBox);
    auto *dlDesc = new QLabel(
        tr("Download the current server configuration file (vpn_server.config) as a UTF-8 text file.\n"
           "You can edit advanced parameters (such as DisableDDnsClient) locally and re-upload it."));
    dlDesc->setWordWrap(true);
    dlLayout->addWidget(dlDesc);

    auto *dlBtnRow = new QHBoxLayout();
    dlBtnRow->addStretch();
    m_downloadBtn = new QPushButton(tr("Download Config File..."));
    connect(m_downloadBtn, &QPushButton::clicked, this, &ConfigFileDialog::onDownloadConfig);
    dlBtnRow->addWidget(m_downloadBtn);
    dlLayout->addLayout(dlBtnRow);
    mainLayout->addWidget(dlBox);

    // --- Upload Section ---
    auto *ulBox = new QGroupBox(tr("Upload Configuration File (Restore / Apply)"));
    auto *ulLayout = new QVBoxLayout(ulBox);
    auto *ulDesc = new QLabel(
        tr("Upload a modified or backup configuration file to the server.\n"
           "Warning: The VPN server service will automatically reload and apply the new configuration immediately, "
           "which will temporarily disconnect active VPN sessions."));
    ulDesc->setWordWrap(true);
    ulLayout->addWidget(ulDesc);

    auto *ulBtnRow = new QHBoxLayout();
    ulBtnRow->addStretch();
    m_uploadBtn = new QPushButton(tr("Upload Config File..."));
    connect(m_uploadBtn, &QPushButton::clicked, this, &ConfigFileDialog::onUploadConfig);
    ulBtnRow->addWidget(m_uploadBtn);
    ulLayout->addLayout(ulBtnRow);
    mainLayout->addWidget(ulBox);

    mainLayout->addStretch();

    // --- Footer & Signal Wiring ---
    auto *bottomRow = new QHBoxLayout();
    m_statusLabel = new DialogStatus(this);
    bottomRow->addWidget(m_statusLabel, 1);
    auto *closeBtn = new QPushButton(tr("Close"));
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    bottomRow->addWidget(closeBtn);
    mainLayout->addLayout(bottomRow);

    connect(m_client, &SoftEtherRpcClient::configFileReceived, this,
        [this](const QString &profileId, const QString &fileName, const QByteArray &fileData)
        {
            if (profileId != m_profile.id)
            {
                return;
            }

            m_downloadBtn->setEnabled(true);

            m_statusLabel->finishProgress(tr("Downloading configuration from server..."));
            if (fileData.isEmpty())
            {
                QMessageBox::warning(this, tr("Error"), tr("Server returned empty configuration data."));
                return;
            }

            const QString baseName = fileName.isEmpty()
                                         ? QStringLiteral("vpn_server.config")
                                         : QFileInfo(fileName).fileName();
            const QString defaultName = QString("%1_%2_%3")
                                            .arg(m_profile.host,
                                                 QDate::currentDate().toString("yyyyMMdd"),
                                                 baseName);

            const QString savePath = QFileDialog::getSaveFileName(
                this,
                tr("Save Server Configuration File"),
                defaultName,
                tr("SoftEther Config (*.config);;All Files (*)"));

            if (savePath.isEmpty())
            {
                m_statusLabel->showMessage(tr("Download canceled."));
                return;
            }

            QFile f(savePath);
            if (f.open(QIODevice::WriteOnly))
            {
                f.write(fileData);
                f.close();
                m_statusLabel->showMessage(tr("Saved configuration file (%1 bytes) to %2")
                                           .arg(fileData.size())
                                           .arg(savePath));
            }
            else
            {
                QMessageBox::critical(this, tr("File Error"), tr("Failed to write file: %1").arg(f.errorString()));
            }
        });

    connect(m_client, &SoftEtherRpcClient::configFileUploaded, this,
        [this](const QString &profileId)
        {
            if (profileId != m_profile.id)
            {
                return;
            }

            m_uploadBtn->setEnabled(true);
            m_statusLabel->showMessage(tr("Configuration uploaded. Server is reloading settings..."));
            QMessageBox::information(
                this,
                tr("Configuration Uploaded"),
                tr("The configuration file has been uploaded and applied.\n"
                   "If you changed the admin password, listening ports, or certificates, "
                   "please update your connection profile accordingly."));
        });

    connect(m_client, &SoftEtherRpcClient::rpcError, this,
        [this](const RpcFailure &failure)
        {
            if (failure.profileId != m_profile.id)
            {
                return;
            }

            if (failure.method == QLatin1String("GetConfig") || failure.method == QLatin1String("SetConfig"))
            {
                m_downloadBtn->setEnabled(true);
                m_uploadBtn->setEnabled(true);
                m_statusLabel->showMessage(tr("Operation failed."));
            }
        });
}

// Requests the current server configuration file for local saving.
void ConfigFileDialog::onDownloadConfig()
{
    m_downloadBtn->setEnabled(false);
    m_statusLabel->showProgress(tr("Downloading configuration from server..."));
    m_client->fetchConfig(m_profile);
}

// Validates a local configuration file and uploads it to overwrite the server config.
void ConfigFileDialog::onUploadConfig()
{
    const QString filePath = QFileDialog::getOpenFileName(
        this,
        tr("Select Server Configuration File to Upload"),
        QString(),
        tr("SoftEther Config (*.config);;All Files (*)"));

    if (filePath.isEmpty())
    {
        return;
    }

    QFile f(filePath);
    if (!f.open(QIODevice::ReadOnly))
    {
        QMessageBox::critical(this, tr("File Error"), tr("Failed to open file: %1").arg(f.errorString()));
        return;
    }

    const QByteArray data = f.readAll();
    f.close();

    // Ensure the payload contains SoftEther's root block marker before uploading
    if (data.isEmpty() || !data.contains("declare root"))
    {
        QMessageBox::warning(
            this,
            tr("Invalid Configuration File"),
            tr("The selected file does not appear to be a valid SoftEther VPN configuration file "
               "(missing 'declare root' header)."));
        return;
    }

    if (QMessageBox::warning(
            this,
            tr("Confirm Configuration Upload"),
            tr("Are you sure you want to overwrite the server configuration with \"%1\" (%2 bytes)?\n\n"
               "The server will reload its configuration immediately.")
                .arg(QFileInfo(filePath).fileName())
                .arg(data.size()),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No) != QMessageBox::Yes) {
        return;
    }

    m_uploadBtn->setEnabled(false);
    m_statusLabel->showProgress(tr("Uploading configuration to server..."));
    m_client->uploadConfig(m_profile, data);
}
