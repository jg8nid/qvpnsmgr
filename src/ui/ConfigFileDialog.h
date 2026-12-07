// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include <QDialog>
#include <QLabel>
#include <QPushButton>

#include "core/ServerProfile.h"
#include "core/SoftEtherRpcClient.h"

// Dialog for downloading and uploading the server configuration file (vpn_server.config).
class ConfigFileDialog : public QDialog
{
    Q_OBJECT

public:
    explicit ConfigFileDialog(SoftEtherRpcClient *client,
                              const ServerProfile &profile,
                              QWidget *parent = nullptr);

private slots:
    void onDownloadConfig();
    void onUploadConfig();

private:
    SoftEtherRpcClient *m_client      = nullptr;
    ServerProfile       m_profile;
    QPushButton        *m_downloadBtn = nullptr;
    QPushButton        *m_uploadBtn   = nullptr;
    QLabel             *m_statusLabel = nullptr;
};
