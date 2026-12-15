// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "LogViewerDialog.h"
#include "RpcStatus.h"

#include <QAbstractItemView>
#include <QByteArray>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIODevice>
#include <QList>
#include <QMessageBox>
#include <QSplitter>
#include <QString>
#include <QVBoxLayout>
#include <QWidget>

LogViewerDialog::LogViewerDialog(SoftEtherRpcClient *client,
                                 const ServerProfile &profile,
                                 QWidget *parent)
    : QDialog(parent), m_client(client), m_profile(profile)
{
    setWindowTitle(tr("Server & HUB Log Files - %1").arg(m_profile.name));
    resize(900, 620);

    auto *mainLayout = new QVBoxLayout(this);

    auto *splitter = new QSplitter(Qt::Vertical, this);

    m_fileTable = new QTableWidget(0, 4, splitter);
    m_fileTable->setHorizontalHeaderLabels({tr("Log File Path"),
                                            tr("Server Name"),
                                            tr("Size (Bytes)"),
                                            tr("Updated Time")});
    m_fileTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_fileTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_fileTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_fileTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    splitter->addWidget(m_fileTable);

    m_logPreview = new QPlainTextEdit(splitter);
    m_logPreview->setReadOnly(true);
    m_logPreview->setPlaceholderText(tr("Select a log file above and click 'View Log' or double-click a row..."));
    splitter->addWidget(m_logPreview);
    splitter->setStretchFactor(0, 2);
    splitter->setStretchFactor(1, 3);

    mainLayout->addWidget(splitter);

    auto *btnLayout = new QHBoxLayout();
    m_refreshBtn = new QPushButton(tr("Refresh List"), this);
    m_viewBtn = new QPushButton(tr("View Log"), this);
    m_saveBtn = new QPushButton(tr("Download && Save..."), this);
    auto *closeBtn = new QPushButton(tr("Close"), this);

    m_viewBtn->setEnabled(false);
    m_saveBtn->setEnabled(false);

    btnLayout->addWidget(m_refreshBtn);
    btnLayout->addWidget(m_viewBtn);
    btnLayout->addWidget(m_saveBtn);
    btnLayout->addStretch();
    btnLayout->addWidget(closeBtn);
    mainLayout->addLayout(btnLayout);

    m_statusLabel = new DialogStatus(this);
    mainLayout->addWidget(m_statusLabel);

    connect(m_refreshBtn, &QPushButton::clicked, this, &LogViewerDialog::onRefreshList);
    connect(m_viewBtn, &QPushButton::clicked, this, &LogViewerDialog::onViewSelectedLog);
    connect(m_saveBtn, &QPushButton::clicked, this, &LogViewerDialog::onSaveLogToFile);
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);

    connect(m_fileTable, &QTableWidget::itemSelectionChanged, this,
        [this]()
        {
            const bool hasSel = m_fileTable->currentRow() >= 0;
            m_viewBtn->setEnabled(hasSel);
            m_saveBtn->setEnabled(hasSel);
        });
    connect(m_fileTable, &QTableWidget::itemDoubleClicked,
        this, &LogViewerDialog::onViewSelectedLog);

    connect(m_client, &SoftEtherRpcClient::enumLogFileReceived, this,
        [this](const QString &profileId, const QList<LogFileInfo> &files)
        {
            if (profileId != m_profile.id)
                return;
            m_files = files;
            m_fileTable->setRowCount(files.size());
            for (int r = 0; r < files.size(); ++r)
            {
                const auto &f = files.at(r);
                m_fileTable->setItem(r, 0, new QTableWidgetItem(f.filePath));
                m_fileTable->setItem(r, 1, new QTableWidgetItem(f.serverName));
                m_fileTable->setItem(r, 2, new QTableWidgetItem(QString::number(f.fileSize)));
                m_fileTable->setItem(r, 3, new QTableWidgetItem(f.updatedTime));
            }
            for (int column = 0; column < 3; ++column)
                m_fileTable->resizeColumnToContents(column);
            m_statusLabel->loaded("EnumLogFile");
        });

    connect(m_client, &SoftEtherRpcClient::logFileChunkReceived,
        this, &LogViewerDialog::handleLogFileChunk);

    connect(m_client, &SoftEtherRpcClient::rpcError, this, [this](const RpcFailure &failure) {
        if (failure.profileId != m_profile.id)
            return;
        if (failure.method == "ReadLogFile")
        {
            m_activeFilePath.clear();
            m_downloadBuffer.clear();
            m_saveAfterDownload = false;
        }
        else if (failure.method != "EnumLogFile")
            return;
        m_statusLabel->loaded(failure.method, false);
        m_statusLabel->showMessage(rpcFailureSummary(failure));
    });
    m_statusLabel->beginLoad({"EnumLogFile"}, false, m_refreshBtn);
    m_client->fetchEnumLogFile(m_profile);
}

void LogViewerDialog::onRefreshList()
{
    m_statusLabel->beginLoad({"EnumLogFile"}, true, m_refreshBtn);
    m_client->fetchEnumLogFile(m_profile);
}

void LogViewerDialog::onViewSelectedLog()
{
    startDownload(false);
}

void LogViewerDialog::onSaveLogToFile()
{
    startDownload(true);
}

void LogViewerDialog::handleLogFileChunk(const QString &profileId, const QString &filePath, quint32 offset, const QByteArray &data)
{
    if (profileId != m_profile.id || filePath != m_activeFilePath)
        return;

    if (!data.isEmpty())
    {
        m_downloadBuffer.append(data);
        const quint32 nextOffset = offset + static_cast<quint32>(data.size());
        m_statusLabel->showProgress(tr("Downloading %1... (%2 / %3 bytes)")
                                   .arg(m_activeFilePath)
                                   .arg(m_downloadBuffer.size())
                                   .arg(m_expectedSize));
        if (nextOffset < m_expectedSize)
        {
            m_client->readLogFile(m_profile, m_activeServerName, m_activeFilePath, nextOffset);
            return;
        }
    }

    m_statusLabel->showMessage(tr("Loaded %1 (%2 bytes).").arg(m_activeFilePath).arg(m_downloadBuffer.size()));
    m_logPreview->setPlainText(QString::fromUtf8(m_downloadBuffer));

    if (m_saveAfterDownload)
    {
        m_saveAfterDownload = false;
        const QString defaultName = QFileInfo(m_activeFilePath).fileName();
        const QString savePath = QFileDialog::getSaveFileName(
            this, tr("Save Log File"), defaultName, tr("Log Files (*.log);;All Files (*)"));
        if (!savePath.isEmpty())
        {
            QFile out(savePath);
            if (out.open(QIODevice::WriteOnly))
            {
                out.write(m_downloadBuffer);
                out.close();
                m_statusLabel->showMessage(tr("Saved to %1").arg(savePath));
            }
            else
            {
                QMessageBox::warning(this, tr("Save Error"), tr("Failed to write file: %1").arg(savePath));
            }
        }
    }
}

void LogViewerDialog::startDownload(bool saveAfterDownload)
{
    const int row = m_fileTable->currentRow();
    if (row < 0 || row >= m_files.size())
        return;

    const auto &info = m_files.at(row);
    m_activeFilePath = info.filePath;
    m_activeServerName = info.serverName;
    m_expectedSize = info.fileSize;
    m_downloadBuffer.clear();
    m_saveAfterDownload = saveAfterDownload;

    m_statusLabel->showProgress(tr("Downloading %1...").arg(m_activeFilePath));
    m_client->readLogFile(m_profile, m_activeServerName, m_activeFilePath, 0);
}
