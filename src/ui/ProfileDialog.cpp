// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "ProfileDialog.h"
#include "core/PasswordStore.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFontDatabase>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QIODevice>
#include <QMessageBox>
#include <QPushButton>
#include <QShortcut>
#include <QString>
#include <QVBoxLayout>
#include <QWidget>

ProfileDialog::ProfileDialog(const ServerProfile &profile, QWidget *parent)
    : QDialog(parent), m_profile(profile)
{
    setWindowTitle(profile.name.isEmpty() ? tr("New Connection Setting") : tr("Edit Connection Setting"));

    auto *mainLayout = new QVBoxLayout(this);
    auto *form = new QFormLayout();

    m_nameEdit = new QLineEdit(m_profile.name);
    m_nameEdit->setPlaceholderText(tr("e.g. AlmaLinux 9 VPN Server"));

    m_hostEdit = new QLineEdit(m_profile.host);
    m_hostEdit->setPlaceholderText(tr("e.g. 192.168.1.10 or vpn.example.local"));

    m_portSpin = new QSpinBox();
    m_portSpin->setRange(1, 65535);
    m_portSpin->setValue(m_profile.port);
    m_portSpin->setToolTip(tr("Default: 5555 (443, 992, 1194 are also available)"));

    m_profile.adminPassword.clear();
    m_passwordMode = new QComboBox();
    if (profile.passwordMode == PasswordMode::Legacy || profile.passwordMode == PasswordMode::Keychain)
        m_passwordMode->addItem(tr("Keep saved password"), -1);
    if (PasswordStore::supported())
        m_passwordMode->addItem(tr("Save in system keychain"), int(PasswordMode::Keychain));
    m_passwordMode->addItem(tr("Ask on each connection"), int(PasswordMode::Prompt));
    m_passwordMode->addItem(tr("No password"), int(PasswordMode::None));
    if (!profile.host.isEmpty() && (profile.passwordMode == PasswordMode::Prompt ||
                                    profile.passwordMode == PasswordMode::None))
        m_passwordMode->setCurrentIndex(m_passwordMode->findData(int(profile.passwordMode)));

    m_passwordEdit = new QLineEdit();
    m_passwordEdit->setEchoMode(QLineEdit::Password);
    const auto updatePasswordField = [this] {
        m_passwordEdit->setEnabled(m_passwordMode->currentData().toInt() == int(PasswordMode::Keychain));
    };
    connect(m_passwordMode, &QComboBox::currentIndexChanged, this, updatePasswordField);
    updatePasswordField();

    m_hubEdit = new QLineEdit(m_profile.hubName);
    m_hubEdit->setPlaceholderText(tr("Leave blank for Server Admin Mode"));

    const auto &fingerprint = m_profile.trustedCertSha256;
    m_fingerprintLabel = new QLabel();
    m_fingerprintLabel->setTextFormat(Qt::PlainText);
    m_fingerprintLabel->setSizePolicy(QSizePolicy::MinimumExpanding, QSizePolicy::Minimum);
    m_fingerprintLabel->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    if (fingerprint.isEmpty())
    {
        m_fingerprintLabel->setText(tr("(Not registered - will prompt on first connection)"));
    }
    else
    {
        // Keep the stored value intact. Only split the display at the middle colon.
        QString display = fingerprint;
        if (display.size() == 32 * 3 - 1 && display.at(16 * 3 - 1) == ':')
            display[16 * 3 - 1] = '\n';
        QFont fixed = font();
        fixed.setFamilies(QFontDatabase::systemFont(QFontDatabase::FixedFont).families());
        m_fingerprintLabel->setFont(fixed);
        m_fingerprintLabel->setText(display);
    }

    auto *copyFpBtn = new QPushButton(QShortcut::tr("Copy"));
    copyFpBtn->setEnabled(!fingerprint.isEmpty());
    connect(copyFpBtn, &QPushButton::clicked, this, [this] {
        QApplication::clipboard()->setText(m_profile.trustedCertSha256);
    });
    auto *clearFpBtn = new QPushButton(tr("Clear Trusted Certificate"));
    clearFpBtn->setEnabled(!fingerprint.isEmpty());
    connect(clearFpBtn, &QPushButton::clicked, this,
        [this, clearFpBtn, copyFpBtn]()
        {
            m_profile.trustedCertSha256.clear();
            m_fingerprintLabel->setFont(font());
            m_fingerprintLabel->setText(tr("(Cleared - will prompt on next connection)"));
            copyFpBtn->setEnabled(false);
            clearFpBtn->setEnabled(false);
        });

    form->addRow(tr("Setting Name:"), m_nameEdit);
    form->addRow(tr("Host Name / IP:"), m_hostEdit);
    form->addRow(tr("Port Number:"), m_portSpin);
    form->addRow(tr("Password storage:"), m_passwordMode);
    form->addRow(tr("Admin Password:"), m_passwordEdit);
    form->addRow(tr("Virtual HUB Name:"), m_hubEdit);
    form->addRow(new QLabel(tr("Certificate SHA-256:")));
    form->addRow(m_fingerprintLabel);
    auto *fingerprintActions = new QHBoxLayout();
    fingerprintActions->addWidget(copyFpBtn);
    fingerprintActions->addWidget(clearFpBtn);
    fingerprintActions->addStretch();
    form->addRow(fingerprintActions);

    mainLayout->addLayout(form);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    auto *vpnFileRow = new QHBoxLayout();
    auto *importVpnBtn = new QPushButton(tr("Import from .vpn..."));
    auto *exportVpnBtn = new QPushButton(tr("Export Client .vpn..."));
    connect(buttons, &QDialogButtonBox::accepted, this, [this] {
        const auto updated = this->profile();
        if (m_passwordMode->currentData().toInt() == -1 &&
            (updated.host != m_profile.host || updated.port != m_profile.port || updated.hubName != m_profile.hubName))
        {
            QMessageBox::warning(this, windowTitle(), tr("Choose a new password option for the changed destination."));
            return;
        }
        if (m_passwordEdit->isEnabled() && m_passwordEdit->text().isEmpty())
        {
            QMessageBox::warning(this, windowTitle(), tr("Enter a password or select No password."));
            return;
        }
        accept();
    });
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(importVpnBtn, &QPushButton::clicked, this, &ProfileDialog::onImportVpnFile);
    connect(exportVpnBtn, &QPushButton::clicked, this, &ProfileDialog::onExportVpnFile);
    vpnFileRow->addWidget(importVpnBtn);
    vpnFileRow->addWidget(exportVpnBtn);
    vpnFileRow->addStretch();
    mainLayout->addLayout(vpnFileRow);
    mainLayout->addWidget(buttons);
    resize(sizeHint().expandedTo(QSize(460, 0)));
}

ServerProfile ProfileDialog::profile() const
{
    ServerProfile p = m_profile;
    const QString raw = m_nameEdit->text().trimmed();

    p.name = raw.isEmpty() ? m_hostEdit->text().trimmed() : raw;
    p.host = m_hostEdit->text().trimmed();
    p.port = static_cast<quint16>(m_portSpin->value());
    const int mode = m_passwordMode->currentData().toInt();
    if (mode != -1)
        p.passwordMode = static_cast<PasswordMode>(mode);
    if (mode == int(PasswordMode::Keychain))
        p.adminPassword = m_passwordEdit->text();
    p.hubName = m_hubEdit->text().trimmed();
    return p;
}

void ProfileDialog::onImportVpnFile()
{
    const QString filePath = QFileDialog::getOpenFileName(
        this,
        tr("Import SoftEther VPN Connection Setting (.vpn)"),
        QString(),
        tr("SoftEther VPN Connection Files (*.vpn);;All Files (*)"));
    if (filePath.isEmpty())
        return;

    QFile f(filePath);
    if (!f.open(QIODevice::ReadOnly))
    {
        QMessageBox::critical(this, tr("File Error"), tr("Failed to open file: %1").arg(f.errorString()));
        return;
    }

    ServerProfile imported;
    if (!VpnFileCodec::importFromVpnFile(QString::fromUtf8(f.readAll()), imported))
    {
        QMessageBox::warning(this, tr("Invalid .vpn File"),
                             tr("Could not find a valid HostName entry in the selected .vpn file."));
        return;
    }

    m_nameEdit->setText(imported.name);
    m_hostEdit->setText(imported.host);
    m_portSpin->setValue(imported.port);
    m_hubEdit->setText(imported.hubName);
}

void ProfileDialog::onExportVpnFile()
{
    const ServerProfile cur = profile();
    if (cur.host.isEmpty())
    {
        QMessageBox::warning(this, tr("Input Error"), tr("Please enter a Host Name / IP first."));
        return;
    }

    QDialog dlg(this);
    dlg.setWindowTitle(tr("Export Client .vpn Setting File"));
    dlg.resize(400, 210);

    auto *layout = new QVBoxLayout(&dlg);
    auto *form = new QFormLayout();

    auto *accEdit = new QLineEdit(cur.name, &dlg);
    auto *hubEdit = new QLineEdit(cur.hubName.isEmpty() ? QStringLiteral("DEFAULT") : cur.hubName, &dlg);
    auto *userEdit = new QLineEdit(&dlg);
    userEdit->setPlaceholderText(tr("Optional VPN client username"));
    auto *checkCertBox = new QCheckBox(tr("Verify Server Certificate on Client"), &dlg);

    form->addRow(tr("Connection Name:"), accEdit);
    form->addRow(tr("Target Virtual HUB:"), hubEdit);
    form->addRow(tr("Client Username:"), userEdit);
    form->addRow(QString(), checkCertBox);
    layout->addLayout(form);

    auto *btns = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    connect(btns, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(btns, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    layout->addWidget(btns);

    if (dlg.exec() != QDialog::Accepted)
        return;

    VpnClientExportOptions opts;
    opts.accountName = accEdit->text().trimmed();
    opts.hostName = cur.host;
    opts.port = cur.port;
    opts.hubName = hubEdit->text().trimmed();
    opts.userName = userEdit->text().trimmed();
    opts.checkServerCert = checkCertBox->isChecked();

    const QString defaultName = QString("%1_%2.vpn").arg(cur.host, opts.hubName.isEmpty() ? QStringLiteral("DEFAULT") : opts.hubName);
    const QString savePath = QFileDialog::getSaveFileName(
        this,
        tr("Save Client .vpn Connection File"),
        defaultName,
        tr("SoftEther VPN Connection File (*.vpn);;All Files (*)"));
    if (savePath.isEmpty())
        return;

    QFile out(savePath);
    if (!out.open(QIODevice::WriteOnly))
    {
        QMessageBox::critical(this, tr("File Error"), tr("Failed to write file: %1").arg(out.errorString()));
        return;
    }

    out.write(VpnFileCodec::generateVpnFileContent(opts).toUtf8());
    out.close();
    QMessageBox::information(this, tr("Completed"),
                             tr("Exported client connection setting file to:\n%1").arg(savePath));
}
