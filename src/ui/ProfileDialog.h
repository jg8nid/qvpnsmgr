// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include "core/ServerProfile.h"

#include <QComboBox>
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QSpinBox>

// Dialog for creating or editing a server connection profile and inspecting/clearing its TOFU fingerprint.
class ProfileDialog : public QDialog
{
    Q_OBJECT

public:
    explicit ProfileDialog(const ServerProfile &profile, QWidget *parent = nullptr);

    ServerProfile profile() const;

private slots:
    void onImportVpnFile();
    void onExportVpnFile();

private:
    ServerProfile m_profile;

    QLineEdit *m_nameEdit = nullptr;
    QLineEdit *m_hostEdit = nullptr;
    QSpinBox *m_portSpin = nullptr;
    QComboBox *m_passwordMode = nullptr;
    QLineEdit *m_passwordEdit = nullptr;
    QLineEdit *m_hubEdit = nullptr;
    QLabel *m_fingerprintLabel = nullptr;
};
