// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include <QDialog>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTableWidget>

#include "core/ServerProfile.h"
#include "core/SoftEtherRpcClient.h"

class LogViewerDialog : public QDialog
{
    Q_OBJECT

public:
    explicit LogViewerDialog(SoftEtherRpcClient *client,
                             const ServerProfile &profile,
                             QWidget *parent = nullptr);

private slots:
    void onRefreshList();
    void onViewSelectedLog();
    void onSaveLogToFile();

private:
    void startDownload(bool saveAfterDownload);

    SoftEtherRpcClient *m_client = nullptr;
    ServerProfile m_profile;
    QList<LogFileInfo> m_files;

    QTableWidget *m_fileTable = nullptr;
    QPlainTextEdit *m_logPreview = nullptr;
    QPushButton *m_refreshBtn = nullptr;
    QPushButton *m_viewBtn = nullptr;
    QPushButton *m_saveBtn = nullptr;
    QLabel *m_statusLabel = nullptr;

    // Chunked download state
    QString m_activeFilePath;
    QString m_activeServerName;
    quint32 m_expectedSize = 0;
    QByteArray m_downloadBuffer;
    bool m_saveAfterDownload = false;
};
