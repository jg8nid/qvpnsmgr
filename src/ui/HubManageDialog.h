// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include <QCheckBox>
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTableWidget>

#include "core/ServerProfile.h"
#include "core/SoftEtherRpcClient.h"

// Management dialog for a single Virtual HUB (Users, Groups, Sessions, Auth Settings, and SecureNAT).
class HubManageDialog : public QDialog
{
    Q_OBJECT

public:
    explicit HubManageDialog(SoftEtherRpcClient *client,
                             const ServerProfile &profile,
                             const QString &hubName,
                             QWidget *parent = nullptr);

private slots:
    void refreshAll();
    void updateButtonStates();

    // Users tab
    void onCreateUser();
    void onEditUser();
    void onDeleteUser();

    // Groups tab
    void onCreateGroup();
    void onEditGroup();
    void onDeleteGroup();

    // Sessions tab
    void onDisconnectSession();

    // Auth Settings tab (RADIUS & Trusted Root CA)
    void onSaveRadius();
    void onAddHubCa();
    void onDeleteHubCa();

    // SecureNAT tab
    void onEnableSecureNat();
    void onDisableSecureNat();
    void onSaveSecureNatOption();

private:
    void openUserEditor(bool isEdit);
    void openGroupEditor(bool isEdit);

    SoftEtherRpcClient *m_client = nullptr;
    ServerProfile       m_profile;
    QString             m_hubName;

    // Cached data models
    QList<UserSummary>  m_users;
    QList<GroupSummary> m_groups;
    QList<HubCaSummary> m_caList;

    // Users tab widgets
    QTableWidget *m_userTable     = nullptr;
    QPushButton  *m_editUserBtn   = nullptr;
    QPushButton  *m_deleteUserBtn = nullptr;

    // Groups tab widgets
    QTableWidget *m_groupTable     = nullptr;
    QPushButton  *m_editGroupBtn   = nullptr;
    QPushButton  *m_deleteGroupBtn = nullptr;

    // Sessions tab widgets
    QTableWidget *m_sessionTable         = nullptr;
    QPushButton  *m_disconnectSessionBtn = nullptr;

    // Auth Settings tab widgets (RADIUS & Trusted Root CA)
    QCheckBox   *m_useRadiusCheck  = nullptr;
    QLineEdit   *m_radiusHostEdit  = nullptr;
    QSpinBox    *m_radiusPortSpin  = nullptr;
    QLineEdit   *m_radiusSecretEdit = nullptr;
    QSpinBox    *m_radiusRetrySpin = nullptr;
    QPushButton *m_saveRadiusBtn   = nullptr;

    QTableWidget *m_caTable     = nullptr;
    QPushButton  *m_addCaBtn    = nullptr;
    QPushButton  *m_deleteCaBtn = nullptr;

    // SecureNAT tab widgets
    QLabel      *m_snatStateLabel  = nullptr;
    QPushButton *m_enableSnatBtn   = nullptr;
    QPushButton *m_disableSnatBtn  = nullptr;

    QLineEdit *m_snatMacEdit  = nullptr;
    QLineEdit *m_snatIpEdit   = nullptr;
    QLineEdit *m_snatMaskEdit = nullptr;

    QCheckBox *m_snatUseNatCheck    = nullptr;
    QSpinBox  *m_snatMtuSpin        = nullptr;
    QSpinBox  *m_snatTcpTimeoutSpin = nullptr;
    QSpinBox  *m_snatUdpTimeoutSpin = nullptr;
    QCheckBox *m_snatSaveLogCheck   = nullptr;

    QCheckBox *m_snatUseDhcpCheck    = nullptr;
    QLineEdit *m_snatDhcpStartEdit   = nullptr;
    QLineEdit *m_snatDhcpEndEdit     = nullptr;
    QLineEdit *m_snatDhcpMaskEdit    = nullptr;
    QSpinBox  *m_snatDhcpExpireSpin  = nullptr;
    QLineEdit *m_snatDhcpGwEdit      = nullptr;
    QLineEdit *m_snatDhcpDns1Edit    = nullptr;
    QLineEdit *m_snatDhcpDns2Edit    = nullptr;
    QLineEdit *m_snatDhcpDomainEdit  = nullptr;
    QLineEdit *m_snatDhcpRoutesEdit  = nullptr;

    // Footer status label
    QLabel *m_statusLabel = nullptr;
};
