// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include <QCheckBox>
#include <QComboBox>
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

    // Properties tab
    void onSaveHubProperties();

    // Source IP ACL tab
    void onAddAcItem();
    void onEditAcItem();
    void onDeleteAcItem();
    void onMoveAcItemUp();
    void onMoveAcItemDown();
    void onSaveAcList();

    // Access List (Packet Filter) tab
    void onAddAccessItem();
    void onEditAccessItem();
    void onDeleteAccessItem();
    void onToggleAccessItemActive();
    void onMoveAccessItemUp();
    void onMoveAccessItemDown();
    void onSaveAccessList();

    // Cascade Connections (Links) tab
    void onCreateLink();
    void onEditLink();
    void onDeleteLink();
    void onSetLinkOnline();
    void onSetLinkOffline();
    void onCheckLinkStatus();

    // Log Settings tab
    void onSaveHubLog();

    // MAC & IP Tables tabs
    void onDeleteMacTable();
    void onDeleteIpTable();

    // Session & HUB detailed status
    void onShowSessionStatus();
    void onShowHubStatus();

    // SecureNAT tables
    void onShowSecureNatTables();

    void onEditHubExtOptions();
    void onEditHubAdminOptions();

    void onEditHubMsg();

private:
    void openUserEditor(bool isEdit);
    void openGroupEditor(bool isEdit);
    void openAcItemEditor(bool isEdit);
    void rebuildAcTable();
    void openAccessItemEditor(bool isEdit);
    void rebuildAccessTable();
    void openLinkEditor(bool isEdit, const LinkDetail &initial);
    void openUserEditor(bool isEdit, const UserDetail &initial);
    void openGroupEditor(bool isEdit, const GroupDetail &initial);
    void openHubOptionsDialog(bool isAdminOptions);

    SoftEtherRpcClient *m_client = nullptr;
    ServerProfile m_profile;
    QString m_hubName;
    QList<AccessListItem> m_accessList;
    QList<LinkSummary> m_links;

    // Cached data models
    QList<UserSummary> m_users;
    QList<GroupSummary> m_groups;
    QList<HubCaSummary> m_caList;

    // Users tab widgets
    QTableWidget *m_userTable = nullptr;
    QPushButton *m_editUserBtn = nullptr;
    QPushButton *m_deleteUserBtn = nullptr;

    // Groups tab widgets
    QTableWidget *m_groupTable = nullptr;
    QPushButton *m_editGroupBtn = nullptr;
    QPushButton *m_deleteGroupBtn = nullptr;

    // Sessions tab widgets
    QTableWidget *m_sessionTable = nullptr;
    QPushButton *m_disconnectSessionBtn = nullptr;

    // Auth Settings tab widgets (RADIUS & Trusted Root CA)
    QCheckBox *m_useRadiusCheck = nullptr;
    QLineEdit *m_radiusHostEdit = nullptr;
    QSpinBox *m_radiusPortSpin = nullptr;
    QLineEdit *m_radiusSecretEdit = nullptr;
    QSpinBox *m_radiusRetrySpin = nullptr;
    QPushButton *m_saveRadiusBtn = nullptr;

    QTableWidget *m_caTable = nullptr;
    QPushButton *m_addCaBtn = nullptr;
    QPushButton *m_deleteCaBtn = nullptr;

    // SecureNAT tab widgets
    QLabel *m_snatStateLabel = nullptr;
    QPushButton *m_enableSnatBtn = nullptr;
    QPushButton *m_disableSnatBtn = nullptr;

    QLineEdit *m_snatMacEdit = nullptr;
    QLineEdit *m_snatIpEdit = nullptr;
    QLineEdit *m_snatMaskEdit = nullptr;

    QCheckBox *m_snatUseNatCheck = nullptr;
    QSpinBox *m_snatMtuSpin = nullptr;
    QSpinBox *m_snatTcpTimeoutSpin = nullptr;
    QSpinBox *m_snatUdpTimeoutSpin = nullptr;
    QCheckBox *m_snatSaveLogCheck = nullptr;

    QCheckBox *m_snatUseDhcpCheck = nullptr;
    QLineEdit *m_snatDhcpStartEdit = nullptr;
    QLineEdit *m_snatDhcpEndEdit = nullptr;
    QLineEdit *m_snatDhcpMaskEdit = nullptr;
    QSpinBox *m_snatDhcpExpireSpin = nullptr;
    QLineEdit *m_snatDhcpGwEdit = nullptr;
    QLineEdit *m_snatDhcpDns1Edit = nullptr;
    QLineEdit *m_snatDhcpDns2Edit = nullptr;
    QLineEdit *m_snatDhcpDomainEdit = nullptr;
    QLineEdit *m_snatDhcpRoutesEdit = nullptr;

    // Footer status label
    QLabel *m_statusLabel = nullptr;

    // Cached data models (existing + new)
    HubProperties m_hubProps;
    QList<AcListItem> m_acList;

    // Properties tab widgets
    QSpinBox *m_maxSessionSpin = nullptr;
    QCheckBox *m_noEnumCheck = nullptr;
    QCheckBox *m_changeHubPassCheck = nullptr;
    QLineEdit *m_hubPassEdit = nullptr;
    QLineEdit *m_hubPassConfirmEdit = nullptr;
    QPushButton *m_saveHubPropsBtn = nullptr;

    // Source IP ACL tab widgets
    QTableWidget *m_acTable = nullptr;
    QPushButton *m_addAcBtn = nullptr;
    QPushButton *m_editAcBtn = nullptr;
    QPushButton *m_deleteAcBtn = nullptr;
    QPushButton *m_moveUpAcBtn = nullptr;
    QPushButton *m_moveDownAcBtn = nullptr;
    QPushButton *m_saveAcBtn = nullptr;

    // Access List (Packet Filter) tab widgets
    QTableWidget *m_accessTable = nullptr;
    QPushButton *m_addAccessBtn = nullptr;
    QPushButton *m_editAccessBtn = nullptr;
    QPushButton *m_deleteAccessBtn = nullptr;
    QPushButton *m_toggleAccessBtn = nullptr;
    QPushButton *m_moveUpAccessBtn = nullptr;
    QPushButton *m_moveDownAccessBtn = nullptr;
    QPushButton *m_saveAccessBtn = nullptr;

    // Cascade Connections (Links) tab widgets
    QTableWidget *m_linkTable = nullptr;
    QPushButton *m_editLinkBtn = nullptr;
    QPushButton *m_deleteLinkBtn = nullptr;
    QPushButton *m_onlineLinkBtn = nullptr;
    QPushButton *m_offlineLinkBtn = nullptr;
    QPushButton *m_statusLinkBtn = nullptr;

    // Log Settings tab widgets
    QCheckBox *m_saveSecLogCheck = nullptr;
    QComboBox *m_secLogSwitchCombo = nullptr;
    QCheckBox *m_savePktLogCheck = nullptr;
    QComboBox *m_pktLogSwitchCombo = nullptr;
    QComboBox *m_pktLogItemCombos[8] = {nullptr};
    QPushButton *m_saveHubLogBtn = nullptr;

    // MAC Table tab widgets
    QList<MacTableEntry> m_macEntries;
    QTableWidget *m_macTable = nullptr;
    QPushButton *m_deleteMacBtn = nullptr;

    // IP Table tab widgets
    QList<IpTableEntry> m_ipEntries;
    QTableWidget *m_ipTable = nullptr;
    QPushButton *m_deleteIpBtn = nullptr;

    QPushButton *m_sessionDetailBtn = nullptr;
    QPushButton *m_hubStatusBtn = nullptr;
    QPushButton *m_snatTablesBtn = nullptr;
};
