// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "ProfileDialog.h"

#include <QDialogButtonBox>
#include <QFormLayout>
#include <QPushButton>
#include <QVBoxLayout>

ProfileDialog::ProfileDialog(const ServerProfile &profile, QWidget *parent)
    : QDialog(parent), m_profile(profile)
{
    setWindowTitle(profile.name.isEmpty() ? tr("New Connection Setting") : tr("Edit Connection Setting"));
    resize(460, 270);

    auto *mainLayout = new QVBoxLayout(this);
    auto *form       = new QFormLayout();

    m_nameEdit = new QLineEdit(m_profile.name);
    m_nameEdit->setPlaceholderText(tr("e.g. AlmaLinux 9 VPN Server"));

    m_hostEdit = new QLineEdit(m_profile.host);
    m_hostEdit->setPlaceholderText(tr("e.g. 192.168.1.10 or vpn.example.local"));

    m_portSpin = new QSpinBox();
    m_portSpin->setRange(1, 65535);
    m_portSpin->setValue(m_profile.port);
    m_portSpin->setToolTip(tr("Default: 5555 (443, 992, 1194 are also available)"));

    m_passwordEdit = new QLineEdit(m_profile.adminPassword);
    m_passwordEdit->setEchoMode(QLineEdit::Password);
    m_passwordEdit->setPlaceholderText(tr("Leave blank if no password is set"));

    m_hubEdit = new QLineEdit(m_profile.hubName);
    m_hubEdit->setPlaceholderText(tr("Leave blank for Server Admin Mode"));

    // Display stored TOFU SHA-256 certificate fingerprint and allow resetting it
    m_fingerprintLabel = new QLabel(
        m_profile.trustedCertSha256.isEmpty()
            ? tr("(Not registered - will prompt on first connection)")
            : m_profile.trustedCertSha256);
    m_fingerprintLabel->setWordWrap(true);
    m_fingerprintLabel->setStyleSheet("font-family: monospace; font-size: 11px;");

    auto *clearFpBtn = new QPushButton(tr("Clear Trusted Certificate"));
    clearFpBtn->setEnabled(!m_profile.trustedCertSha256.isEmpty());
    connect(clearFpBtn, &QPushButton::clicked, this, [this, clearFpBtn]()
    {
        m_profile.trustedCertSha256.clear();
        m_fingerprintLabel->setText(tr("(Cleared - will prompt on next connection)"));
        clearFpBtn->setEnabled(false);
    });

    form->addRow(tr("Setting Name:"), m_nameEdit);
    form->addRow(tr("Host Name / IP:"), m_hostEdit);
    form->addRow(tr("Port Number:"), m_portSpin);
    form->addRow(tr("Admin Password:"), m_passwordEdit);
    form->addRow(tr("Virtual HUB Name:"), m_hubEdit);
    form->addRow(tr("Certificate SHA-256:"), m_fingerprintLabel);
    form->addRow(QString(), clearFpBtn);

    mainLayout->addLayout(form);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    mainLayout->addWidget(buttons);
}

ServerProfile ProfileDialog::profile() const
{
    ServerProfile p   = m_profile;
    const QString raw = m_nameEdit->text().trimmed();

    p.name          = raw.isEmpty() ? m_hostEdit->text().trimmed() : raw;
    p.host          = m_hostEdit->text().trimmed();
    p.port          = static_cast<quint16>(m_portSpin->value());
    p.adminPassword = m_passwordEdit->text();
    p.hubName       = m_hubEdit->text().trimmed();
    return p;
}
