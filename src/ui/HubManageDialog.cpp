// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "HubManageDialog.h"

#include <QComboBox>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLineEdit>
#include <QLocale>
#include <QMessageBox>
#include <QScrollArea>
#include <QSpinBox>
#include <QSslCertificate>
#include <QStackedWidget>
#include <QTabWidget>
#include <QVBoxLayout>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

namespace
{
QString authTypeLabel(quint32 authType)
{
    switch (authType)
    {
    case 0:
        return QObject::tr("Anonymous");
    case 1:
        return QObject::tr("Password");
    case 2:
        return QObject::tr("User Certificate");
    case 3:
        return QObject::tr("Root Certificate");
    case 4:
        return QObject::tr("RADIUS");
    case 5:
        return QObject::tr("NT Domain");
    default:
        return QObject::tr("Other (%1)").arg(authType);
    }
}

struct GeneratedClientCert
{
    bool       ok = false;
    QByteArray certDer;
    QByteArray certPem;
    QByteArray keyPem;
    QByteArray pkcs12Der;
    QString    errorString;
};

// Generates a self-signed X.509 v3 client certificate and RSA-2048 private key using OpenSSL 3.x APIs.
GeneratedClientCert generateClientCertificate(const QString &commonName,
                                              const QString &organization,
                                              int validDays,
                                              const QString &p12Password)
{
    GeneratedClientCert out;

    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!kctx)
    {
        out.errorString = QStringLiteral("EVP_PKEY_CTX_new_id failed");
        return out;
    }

    EVP_PKEY *pkey = nullptr;
    if (EVP_PKEY_keygen_init(kctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0 ||
        EVP_PKEY_keygen(kctx, &pkey) <= 0)
    {
        EVP_PKEY_CTX_free(kctx);
        out.errorString = QStringLiteral("RSA 2048 key generation failed");
        return out;
    }
    EVP_PKEY_CTX_free(kctx);

    X509 *x509 = X509_new();
    X509_set_version(x509, 2); // X.509 v3

    // Random 64-bit positive serial number
    quint64 serial = 0;
    RAND_bytes(reinterpret_cast<unsigned char *>(&serial), sizeof(serial));
    serial &= 0x7FFFFFFFFFFFFFFFULL;
    if (serial == 0)
        serial = 1;
    ASN1_INTEGER_set_uint64(X509_get_serialNumber(x509), serial);

    X509_gmtime_adj(X509_getm_notBefore(x509), 0);
    X509_gmtime_adj(X509_getm_notAfter(x509), static_cast<long>(validDays) * 86400L);
    X509_set_pubkey(x509, pkey);

    // OpenSSL 3.x: allocate a fresh X509_NAME instead of mutating X509_get_subject_name()
    X509_NAME *name = X509_NAME_new();
    const QByteArray cnUtf8 = commonName.toUtf8();
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
                               reinterpret_cast<const unsigned char *>(cnUtf8.constData()), -1, -1, 0);
    if (!organization.isEmpty())
    {
        const QByteArray orgUtf8 = organization.toUtf8();
        X509_NAME_add_entry_by_txt(name, "O", MBSTRING_UTF8,
                                   reinterpret_cast<const unsigned char *>(orgUtf8.constData()), -1, -1, 0);
    }
    X509_set_subject_name(x509, name);
    X509_set_issuer_name(x509, name);
    X509_NAME_free(name);

    if (X509_sign(x509, pkey, EVP_sha256()) <= 0)
    {
        X509_free(x509);
        EVP_PKEY_free(pkey);
        out.errorString = QStringLiteral("X509_sign failed");
        return out;
    }

    // Export DER certificate for SoftEther UserX_bin parameter
    unsigned char *derBuf = nullptr;
    const int derLen = i2d_X509(x509, &derBuf);
    if (derLen > 0 && derBuf)
    {
        out.certDer = QByteArray(reinterpret_cast<const char *>(derBuf), derLen);
        OPENSSL_free(derBuf);
    }

    // Export PEM certificate & private key
    BIO *certBio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(certBio, x509);
    BUF_MEM *certMem = nullptr;
    BIO_get_mem_ptr(certBio, &certMem);
    out.certPem = QByteArray(certMem->data, static_cast<int>(certMem->length));
    BIO_free(certBio);

    BIO *keyBio = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(keyBio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    BUF_MEM *keyMem = nullptr;
    BIO_get_mem_ptr(keyBio, &keyMem);
    out.keyPem = QByteArray(keyMem->data, static_cast<int>(keyMem->length));
    BIO_free(keyBio);

    // Export PKCS#12 (.p12) bundle for client import
    const QByteArray passUtf8 = p12Password.toUtf8();
    PKCS12 *p12 = PKCS12_create(passUtf8.constData(), cnUtf8.constData(), pkey, x509, nullptr, 0, 0, 0, 0, 0);
    if (p12)
    {
        BIO *p12Bio = BIO_new(BIO_s_mem());
        i2d_PKCS12_bio(p12Bio, p12);
        BUF_MEM *p12Mem = nullptr;
        BIO_get_mem_ptr(p12Bio, &p12Mem);
        out.pkcs12Der = QByteArray(p12Mem->data, static_cast<int>(p12Mem->length));
        BIO_free(p12Bio);
        PKCS12_free(p12);
    }

    X509_free(x509);
    EVP_PKEY_free(pkey);
    out.ok = !out.certDer.isEmpty();
    return out;
}
} // namespace

// ============================================================================
// Constructor & UI Initialization
// ============================================================================

HubManageDialog::HubManageDialog(SoftEtherRpcClient *client,
                                 const ServerProfile &profile,
                                 const QString &hubName,
                                 QWidget *parent)
    : QDialog(parent), m_client(client), m_profile(profile), m_hubName(hubName)
{
    setWindowTitle(tr("Manage Virtual HUB - %1 (%2)").arg(m_hubName, m_profile.name));
    resize(840, 520);

    auto *mainLayout = new QVBoxLayout(this);

    auto *topBar = new QHBoxLayout();
    topBar->addWidget(new QLabel(QString("<b>%1:</b> %2").arg(tr("Virtual HUB"), m_hubName.toHtmlEscaped())));
    topBar->addStretch();
    auto *refreshBtn = new QPushButton(tr("Refresh"));
    connect(refreshBtn, &QPushButton::clicked, this, &HubManageDialog::refreshAll);
    topBar->addWidget(refreshBtn);
    mainLayout->addLayout(topBar);

    auto *tabs = new QTabWidget();

    // --- Tab 1: Users ---
    auto *userTab = new QWidget();
    auto *userLayout = new QVBoxLayout(userTab);

    auto *userBtnRow = new QHBoxLayout();
    auto *createUserBtn = new QPushButton(tr("Create User..."));
    m_editUserBtn = new QPushButton(tr("Edit User..."));
    m_deleteUserBtn = new QPushButton(tr("Delete User"));

    connect(createUserBtn, &QPushButton::clicked, this, &HubManageDialog::onCreateUser);
    connect(m_editUserBtn, &QPushButton::clicked, this, &HubManageDialog::onEditUser);
    connect(m_deleteUserBtn, &QPushButton::clicked, this, &HubManageDialog::onDeleteUser);

    userBtnRow->addWidget(createUserBtn);
    userBtnRow->addWidget(m_editUserBtn);
    userBtnRow->addWidget(m_deleteUserBtn);
    userBtnRow->addStretch();
    userLayout->addLayout(userBtnRow);

    m_userTable = new QTableWidget(0, 6);
    m_userTable->setHorizontalHeaderLabels({
        tr("User Name"), tr("Full Name"), tr("Group"), tr("Auth Method"), tr("Logins"), tr("Transfer Bytes")
    });
    m_userTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_userTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_userTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_userTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_userTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    m_userTable->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    m_userTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_userTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_userTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    connect(m_userTable, &QTableWidget::itemSelectionChanged, this, &HubManageDialog::updateButtonStates);
    connect(m_userTable, &QTableWidget::itemDoubleClicked, this, &HubManageDialog::onEditUser);
    userLayout->addWidget(m_userTable);

    tabs->addTab(userTab, tr("Users"));

    // --- Tab 2: Groups ---
    auto *groupTab = new QWidget();
    auto *groupLayout = new QVBoxLayout(groupTab);

    auto *groupBtnRow = new QHBoxLayout();
    auto *createGroupBtn = new QPushButton(tr("Create Group..."));
    m_editGroupBtn = new QPushButton(tr("Edit Group..."));
    m_deleteGroupBtn = new QPushButton(tr("Delete Group"));

    connect(createGroupBtn, &QPushButton::clicked, this, &HubManageDialog::onCreateGroup);
    connect(m_editGroupBtn, &QPushButton::clicked, this, &HubManageDialog::onEditGroup);
    connect(m_deleteGroupBtn, &QPushButton::clicked, this, &HubManageDialog::onDeleteGroup);

    groupBtnRow->addWidget(createGroupBtn);
    groupBtnRow->addWidget(m_editGroupBtn);
    groupBtnRow->addWidget(m_deleteGroupBtn);
    groupBtnRow->addStretch();
    groupLayout->addLayout(groupBtnRow);

    m_groupTable = new QTableWidget(0, 5);
    m_groupTable->setHorizontalHeaderLabels({
        tr("Group Name"), tr("Full Name"), tr("Description"), tr("Users"), tr("Transfer Bytes")
    });
    m_groupTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_groupTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_groupTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_groupTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_groupTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    m_groupTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_groupTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_groupTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    connect(m_groupTable, &QTableWidget::itemSelectionChanged, this, &HubManageDialog::updateButtonStates);
    connect(m_groupTable, &QTableWidget::itemDoubleClicked, this, &HubManageDialog::onEditGroup);
    groupLayout->addWidget(m_groupTable);

    tabs->addTab(groupTab, tr("Groups"));

    // --- Tab 3: Active Sessions ---
    auto *sessionTab = new QWidget();
    auto *sessionLayout = new QVBoxLayout(sessionTab);

    auto *sessionBtnRow = new QHBoxLayout();
    m_disconnectSessionBtn = new QPushButton(tr("Disconnect Session"));
    connect(m_disconnectSessionBtn, &QPushButton::clicked, this, &HubManageDialog::onDisconnectSession);
    sessionBtnRow->addWidget(m_disconnectSessionBtn);
    sessionBtnRow->addStretch();
    sessionLayout->addLayout(sessionBtnRow);

    m_sessionTable = new QTableWidget(0, 6);
    m_sessionTable->setHorizontalHeaderLabels({
        tr("Session Name"), tr("User Name"), tr("Client Host"), tr("Client IP"), tr("TCP Connections"), tr("Transfer Bytes")
    });
    m_sessionTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_sessionTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_sessionTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_sessionTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_sessionTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    m_sessionTable->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    m_sessionTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_sessionTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_sessionTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    connect(m_sessionTable, &QTableWidget::itemSelectionChanged, this, &HubManageDialog::updateButtonStates);
    sessionLayout->addWidget(m_sessionTable);

    tabs->addTab(sessionTab, tr("Sessions"));

    // --- Tab 4: Auth Settings (RADIUS & Trusted Root CA) ---
    auto *authTab = new QWidget();
    auto *authLayout = new QVBoxLayout(authTab);

    auto *radiusBox = new QGroupBox(tr("RADIUS Authentication Server"));
    auto *radiusLayout = new QVBoxLayout(radiusBox);
    m_useRadiusCheck = new QCheckBox(tr("Use External RADIUS Server for RADIUS-authenticated Users"));
    radiusLayout->addWidget(m_useRadiusCheck);

    auto *radiusForm = new QFormLayout();
    m_radiusHostEdit = new QLineEdit();
    m_radiusHostEdit->setPlaceholderText(tr("e.g. 192.168.1.10 or radius.example.com"));
    m_radiusPortSpin = new QSpinBox();
    m_radiusPortSpin->setRange(1, 65535);
    m_radiusPortSpin->setValue(1812);
    m_radiusSecretEdit = new QLineEdit();
    m_radiusSecretEdit->setEchoMode(QLineEdit::Password);
    m_radiusSecretEdit->setPlaceholderText(tr("RADIUS Shared Secret"));
    m_radiusRetrySpin = new QSpinBox();
    m_radiusRetrySpin->setRange(100, 10000);
    m_radiusRetrySpin->setSingleStep(100);
    m_radiusRetrySpin->setValue(500);
    m_radiusRetrySpin->setSuffix(tr(" ms"));

    radiusForm->addRow(tr("RADIUS Server Host:"), m_radiusHostEdit);
    radiusForm->addRow(tr("UDP Port:"), m_radiusPortSpin);
    radiusForm->addRow(tr("Shared Secret:"), m_radiusSecretEdit);
    radiusForm->addRow(tr("Retry Interval:"), m_radiusRetrySpin);
    radiusLayout->addLayout(radiusForm);

    auto *radiusSaveRow = new QHBoxLayout();
    radiusSaveRow->addStretch();
    m_saveRadiusBtn = new QPushButton(tr("Save RADIUS Settings"));
    connect(m_saveRadiusBtn, &QPushButton::clicked, this, &HubManageDialog::onSaveRadius);
    radiusSaveRow->addWidget(m_saveRadiusBtn);
    radiusLayout->addLayout(radiusSaveRow);

    connect(m_useRadiusCheck, &QCheckBox::toggled, this, [this](bool checked)
    {
        m_radiusHostEdit->setEnabled(checked);
        m_radiusPortSpin->setEnabled(checked);
        m_radiusSecretEdit->setEnabled(checked);
        m_radiusRetrySpin->setEnabled(checked);
    });
    authLayout->addWidget(radiusBox);

    auto *caBox = new QGroupBox(tr("Trusted Root CA Certificates (for Signed Certificate Auth)"));
    auto *caLayout = new QVBoxLayout(caBox);

    auto *caBtnRow = new QHBoxLayout();
    m_addCaBtn = new QPushButton(tr("Add CA Certificate (.crt / .pem)..."));
    m_deleteCaBtn = new QPushButton(tr("Delete CA Certificate"));
    connect(m_addCaBtn, &QPushButton::clicked, this, &HubManageDialog::onAddHubCa);
    connect(m_deleteCaBtn, &QPushButton::clicked, this, &HubManageDialog::onDeleteHubCa);
    caBtnRow->addWidget(m_addCaBtn);
    caBtnRow->addWidget(m_deleteCaBtn);
    caBtnRow->addStretch();
    caLayout->addLayout(caBtnRow);

    m_caTable = new QTableWidget(0, 3);
    m_caTable->setHorizontalHeaderLabels({tr("Subject"), tr("Issuer"), tr("Expires")});
    m_caTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_caTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_caTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_caTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_caTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_caTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    connect(m_caTable, &QTableWidget::itemSelectionChanged, this, &HubManageDialog::updateButtonStates);
    caLayout->addWidget(m_caTable);

    authLayout->addWidget(caBox);
    tabs->addTab(authTab, tr("Auth Settings"));

    // --- Tab 5: SecureNAT (Virtual NAT & DHCP Server) ---
    auto *snatScroll = new QScrollArea();
    snatScroll->setWidgetResizable(true);
    auto *snatTab = new QWidget();
    auto *snatLayout = new QVBoxLayout(snatTab);

    // Enable / Disable action bar
    auto *snatTopBox = new QGroupBox(tr("SecureNAT Function Control"));
    auto *snatTopLayout = new QHBoxLayout(snatTopBox);
    m_snatStateLabel = new QLabel(tr("Status: Checking..."));
    m_enableSnatBtn  = new QPushButton(tr("Enable SecureNAT"));
    m_disableSnatBtn = new QPushButton(tr("Disable SecureNAT"));
    auto *saveSnatBtn = new QPushButton(tr("Save SecureNAT Settings"));
    connect(m_enableSnatBtn, &QPushButton::clicked, this, &HubManageDialog::onEnableSecureNat);
    connect(m_disableSnatBtn, &QPushButton::clicked, this, &HubManageDialog::onDisableSecureNat);
    connect(saveSnatBtn, &QPushButton::clicked, this, &HubManageDialog::onSaveSecureNatOption);

    snatTopLayout->addWidget(m_snatStateLabel);
    snatTopLayout->addSpacing(12);
    snatTopLayout->addWidget(m_enableSnatBtn);
    snatTopLayout->addWidget(m_disableSnatBtn);
    snatTopLayout->addStretch();
    snatTopLayout->addWidget(saveSnatBtn);
    snatLayout->addWidget(snatTopBox);
    m_enableSnatBtn->setEnabled(false);
    m_disableSnatBtn->setEnabled(false);

    // Virtual Host Network Interface
    auto *vhBox = new QGroupBox(tr("Virtual Host Network Interface"));
    auto *vhForm = new QFormLayout(vhBox);
    m_snatMacEdit = new QLineEdit();
    m_snatMacEdit->setPlaceholderText("5E:XX:XX:XX:XX:XX");
    m_snatIpEdit = new QLineEdit();
    m_snatIpEdit->setPlaceholderText("192.168.30.1");
    m_snatMaskEdit = new QLineEdit();
    m_snatMaskEdit->setPlaceholderText("255.255.255.0");
    vhForm->addRow(tr("MAC Address:"), m_snatMacEdit);
    vhForm->addRow(tr("IP Address:"), m_snatIpEdit);
    vhForm->addRow(tr("Subnet Mask:"), m_snatMaskEdit);
    snatLayout->addWidget(vhBox);

    // Virtual NAT Settings
    auto *natBox = new QGroupBox(tr("Virtual NAT Settings"));
    auto *natLayout = new QVBoxLayout(natBox);
    m_snatUseNatCheck = new QCheckBox(tr("Enable Virtual NAT Function"));
    natLayout->addWidget(m_snatUseNatCheck);

    auto *natForm = new QFormLayout();
    m_snatMtuSpin = new QSpinBox();
    m_snatMtuSpin->setRange(576, 1500);
    m_snatMtuSpin->setValue(1500);
    m_snatTcpTimeoutSpin = new QSpinBox();
    m_snatTcpTimeoutSpin->setRange(10, 86400);
    m_snatTcpTimeoutSpin->setValue(1800);
    m_snatTcpTimeoutSpin->setSuffix(tr(" sec"));
    m_snatUdpTimeoutSpin = new QSpinBox();
    m_snatUdpTimeoutSpin->setRange(10, 86400);
    m_snatUdpTimeoutSpin->setValue(60);
    m_snatUdpTimeoutSpin->setSuffix(tr(" sec"));
    m_snatSaveLogCheck = new QCheckBox(tr("Save NAT / DHCP operation logs"));

    natForm->addRow(tr("MTU:"), m_snatMtuSpin);
    natForm->addRow(tr("TCP Session Timeout:"), m_snatTcpTimeoutSpin);
    natForm->addRow(tr("UDP Session Timeout:"), m_snatUdpTimeoutSpin);
    natForm->addRow(QString(), m_snatSaveLogCheck);
    natLayout->addLayout(natForm);
    snatLayout->addWidget(natBox);

    // Virtual DHCP Server Settings
    auto *dhcpBox = new QGroupBox(tr("Virtual DHCP Server Settings"));
    auto *dhcpLayout = new QVBoxLayout(dhcpBox);
    m_snatUseDhcpCheck = new QCheckBox(tr("Enable Virtual DHCP Server Function"));
    dhcpLayout->addWidget(m_snatUseDhcpCheck);

    auto *dhcpForm = new QFormLayout();
    m_snatDhcpStartEdit = new QLineEdit();
    m_snatDhcpStartEdit->setPlaceholderText("192.168.30.10");
    m_snatDhcpEndEdit = new QLineEdit();
    m_snatDhcpEndEdit->setPlaceholderText("192.168.30.200");
    m_snatDhcpMaskEdit = new QLineEdit();
    m_snatDhcpMaskEdit->setPlaceholderText("255.255.255.0");
    m_snatDhcpExpireSpin = new QSpinBox();
    m_snatDhcpExpireSpin->setRange(60, 31536000);
    m_snatDhcpExpireSpin->setValue(7200);
    m_snatDhcpExpireSpin->setSuffix(tr(" sec"));
    m_snatDhcpGwEdit = new QLineEdit();
    m_snatDhcpGwEdit->setPlaceholderText("192.168.30.1 (blank for none)");
    m_snatDhcpDns1Edit = new QLineEdit();
    m_snatDhcpDns1Edit->setPlaceholderText("192.168.30.1");
    m_snatDhcpDns2Edit = new QLineEdit();
    m_snatDhcpDns2Edit->setPlaceholderText(tr("Optional"));
    m_snatDhcpDomainEdit = new QLineEdit();
    m_snatDhcpDomainEdit->setPlaceholderText(tr("Optional"));
    m_snatDhcpRoutesEdit = new QLineEdit();
    m_snatDhcpRoutesEdit->setPlaceholderText(tr("e.g. 192.168.10.0/255.255.255.0/192.168.30.1"));

    dhcpForm->addRow(tr("Start IP Address:"), m_snatDhcpStartEdit);
    dhcpForm->addRow(tr("End IP Address:"), m_snatDhcpEndEdit);
    dhcpForm->addRow(tr("Subnet Mask:"), m_snatDhcpMaskEdit);
    dhcpForm->addRow(tr("Lease Time:"), m_snatDhcpExpireSpin);
    dhcpForm->addRow(tr("Default Gateway:"), m_snatDhcpGwEdit);
    dhcpForm->addRow(tr("DNS Server 1:"), m_snatDhcpDns1Edit);
    dhcpForm->addRow(tr("DNS Server 2:"), m_snatDhcpDns2Edit);
    dhcpForm->addRow(tr("Domain Name:"), m_snatDhcpDomainEdit);
    dhcpForm->addRow(tr("Static Routing Table:"), m_snatDhcpRoutesEdit);
    dhcpLayout->addLayout(dhcpForm);
    snatLayout->addWidget(dhcpBox);

    snatScroll->setWidget(snatTab);
    tabs->addTab(snatScroll, tr("SecureNAT"));

    mainLayout->addWidget(tabs);

    // Bottom status & close
    auto *bottomRow = new QHBoxLayout();
    m_statusLabel = new QLabel();
    bottomRow->addWidget(m_statusLabel, 1);
    auto *closeBtn = new QPushButton(tr("Close"));
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    bottomRow->addWidget(closeBtn);
    mainLayout->addLayout(bottomRow);

    // RPC signal connections
    connect(m_client, &SoftEtherRpcClient::enumUserReceived,
            this, [this](const QString &profileId, const QString &hub, const QList<UserSummary> &users)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        m_users = users;
        QLocale loc;
        m_userTable->setRowCount(users.size());
        for (int row = 0; row < users.size(); ++row)
        {
            const auto &u = users[row];
            m_userTable->setItem(row, 0, new QTableWidgetItem(u.name));
            m_userTable->setItem(row, 1, new QTableWidgetItem(u.realname));
            m_userTable->setItem(row, 2, new QTableWidgetItem(u.groupName));
            m_userTable->setItem(row, 3, new QTableWidgetItem(authTypeLabel(u.authType)));
            m_userTable->setItem(row, 4, new QTableWidgetItem(QString::number(u.numLogin)));
            m_userTable->setItem(row, 5, new QTableWidgetItem(loc.formattedDataSize(static_cast<qint64>(u.totalBytes()))));
        }
        updateButtonStates();
        m_statusLabel->setText(tr("Loaded %1 user(s) and %2 group(s).").arg(m_users.size()).arg(m_groups.size()));
    });

    connect(m_client, &SoftEtherRpcClient::enumGroupReceived,
            this, [this](const QString &profileId, const QString &hub, const QList<GroupSummary> &groups)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        m_groups = groups;
        QLocale loc;
        m_groupTable->setRowCount(groups.size());
        for (int row = 0; row < groups.size(); ++row)
        {
            const auto &g = groups[row];
            m_groupTable->setItem(row, 0, new QTableWidgetItem(g.name));
            m_groupTable->setItem(row, 1, new QTableWidgetItem(g.realname));
            m_groupTable->setItem(row, 2, new QTableWidgetItem(g.note));
            m_groupTable->setItem(row, 3, new QTableWidgetItem(QString::number(g.numUsers)));
            m_groupTable->setItem(row, 4, new QTableWidgetItem(loc.formattedDataSize(static_cast<qint64>(g.totalBytes()))));
        }
        updateButtonStates();
        m_statusLabel->setText(tr("Loaded %1 user(s) and %2 group(s).").arg(m_users.size()).arg(m_groups.size()));
    });

    connect(m_client, &SoftEtherRpcClient::enumSessionReceived,
            this, [this](const QString &profileId, const QString &hub, const QList<SessionSummary> &sessions)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        QLocale loc;
        m_sessionTable->setRowCount(sessions.size());
        for (int row = 0; row < sessions.size(); ++row)
        {
            const auto &s = sessions[row];
            const QString tcpStr = QString("%1 / %2").arg(s.currentNumTcp).arg(s.maxNumTcp);
            m_sessionTable->setItem(row, 0, new QTableWidgetItem(s.name));
            m_sessionTable->setItem(row, 1, new QTableWidgetItem(s.username));
            m_sessionTable->setItem(row, 2, new QTableWidgetItem(s.hostname));
            m_sessionTable->setItem(row, 3, new QTableWidgetItem(s.clientIp));
            m_sessionTable->setItem(row, 4, new QTableWidgetItem(tcpStr));
            m_sessionTable->setItem(row, 5, new QTableWidgetItem(loc.formattedDataSize(static_cast<qint64>(s.totalBytes()))));
        }
        updateButtonStates();
    });

    connect(m_client, &SoftEtherRpcClient::hubSubOperationSucceeded,
            this, [this](const QString &profileId, const QString &hub, const QString &message)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        m_statusLabel->setText(message);
        refreshAll();
    });

    connect(m_client, &SoftEtherRpcClient::groupOperationSucceeded,
            this, [this](const QString &profileId, const QString &hub, const QString &message)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        m_statusLabel->setText(message);
        refreshAll();
    });

    connect(m_client, &SoftEtherRpcClient::hubRadiusReceived,
            this, [this](const QString &profileId, const QString &hub, const HubRadiusConfig &cfg)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        const bool enabled = !cfg.radiusServerName.isEmpty();
        m_useRadiusCheck->setChecked(enabled);
        m_radiusHostEdit->setText(cfg.radiusServerName);
        m_radiusPortSpin->setValue(static_cast<int>(cfg.radiusPort));
        m_radiusSecretEdit->setText(cfg.radiusSecret);
        m_radiusRetrySpin->setValue(static_cast<int>(cfg.radiusRetryInterval));

        m_radiusHostEdit->setEnabled(enabled);
        m_radiusPortSpin->setEnabled(enabled);
        m_radiusSecretEdit->setEnabled(enabled);
        m_radiusRetrySpin->setEnabled(enabled);
    });

    connect(m_client, &SoftEtherRpcClient::hubRadiusSaved,
            this, [this](const QString &profileId, const QString &hub)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        m_statusLabel->setText(tr("RADIUS settings saved."));
        m_client->fetchHubRadius(m_profile, m_hubName);
    });

    connect(m_client, &SoftEtherRpcClient::enumHubCaReceived,
            this, [this](const QString &profileId, const QString &hub, const QList<HubCaSummary> &caList)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        m_caTable->setEnabled(true);
        m_addCaBtn->setEnabled(true);

        m_caList = caList;
        m_caTable->setRowCount(caList.size());
        for (int row = 0; row < caList.size(); ++row)
        {
            const auto &ca = caList[row];
            m_caTable->setItem(row, 0, new QTableWidgetItem(ca.subjectName));
            m_caTable->setItem(row, 1, new QTableWidgetItem(ca.issuerName));
            m_caTable->setItem(row, 2, new QTableWidgetItem(ca.expires));
        }
        updateButtonStates();
    });

    connect(m_client, &SoftEtherRpcClient::hubCaOperationSucceeded,
            this, [this](const QString &profileId, const QString &hub, const QString &message)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        m_statusLabel->setText(message);
        m_client->fetchEnumHubCa(m_profile, m_hubName);
    });

    connect(m_client, &SoftEtherRpcClient::hubCaNotSupported,
            this, [this](const QString &profileId, const QString &hub)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        m_caList.clear();
        m_caTable->setRowCount(0);
        m_caTable->setEnabled(false);
        m_addCaBtn->setEnabled(false);
        m_deleteCaBtn->setEnabled(false);
    });

    connect(m_client, &SoftEtherRpcClient::secureNatOptionReceived,
            this, [this, snatTab, snatScroll](const QString &profileId, const QString &hub, const SecureNatOption &opt)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        snatScroll->setEnabled(true);
        snatTab->setEnabled(true);

        m_snatMacEdit->setText(opt.macAddress);
        m_snatIpEdit->setText(opt.ipAddress);
        m_snatMaskEdit->setText(opt.mask);

        m_snatUseNatCheck->setChecked(opt.useNat);
        m_snatMtuSpin->setValue(static_cast<int>(opt.mtu));
        m_snatTcpTimeoutSpin->setValue(static_cast<int>(opt.natTcpTimeout));
        m_snatUdpTimeoutSpin->setValue(static_cast<int>(opt.natUdpTimeout));
        m_snatSaveLogCheck->setChecked(opt.saveLog);

        m_snatUseDhcpCheck->setChecked(opt.useDhcp);
        m_snatDhcpStartEdit->setText(opt.dhcpLeaseIPStart);
        m_snatDhcpEndEdit->setText(opt.dhcpLeaseIPEnd);
        m_snatDhcpMaskEdit->setText(opt.dhcpSubnetMask);
        m_snatDhcpExpireSpin->setValue(static_cast<int>(opt.dhcpExpireTimeSpan));
        m_snatDhcpGwEdit->setText(opt.dhcpGatewayAddress);
        m_snatDhcpDns1Edit->setText(opt.dhcpDnsServerAddress);
        m_snatDhcpDns2Edit->setText(opt.dhcpDnsServerAddress2);
        m_snatDhcpDomainEdit->setText(opt.dhcpDomainName);
        m_snatDhcpRoutesEdit->setText(opt.dhcpPushRoutes);
    });

    connect(m_client, &SoftEtherRpcClient::secureNatNotSupported,
            this, [this, snatTab](const QString &profileId, const QString &hub)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        snatTab->setEnabled(false);
    });

    connect(m_client, &SoftEtherRpcClient::secureNatOperationSucceeded,
            this, [this](const QString &profileId, const QString &hub, const QString &message)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        m_statusLabel->setText(message);
        m_client->fetchSecureNatOption(m_profile, m_hubName);
        m_client->fetchSecureNatStatus(m_profile, m_hubName);
    });

    connect(m_client, &SoftEtherRpcClient::secureNatStatusChanged,
            this, [this](const QString &profileId, const QString &hub, bool enabled, const QString &modeSummary)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        m_enableSnatBtn->setEnabled(!enabled);
        m_disableSnatBtn->setEnabled(enabled);

        if (enabled)
        {
            const QString detail = modeSummary.isEmpty() ? tr("Active") : modeSummary;
            m_snatStateLabel->setText(tr("Status: Enabled (%1)").arg(detail));
        }
        else
        {
            m_snatStateLabel->setText(tr("Status: Disabled"));
        }
    });

    updateButtonStates();
    refreshAll();
}

// ============================================================================
// Common State & Refresh Slots
// ============================================================================

void HubManageDialog::refreshAll()
{
    m_statusLabel->setText(tr("Refreshing..."));
    m_client->fetchEnumUser(m_profile, m_hubName);
    m_client->fetchEnumGroup(m_profile, m_hubName);
    m_client->fetchEnumSession(m_profile, m_hubName);
    m_client->fetchHubRadius(m_profile, m_hubName);
    m_client->fetchEnumHubCa(m_profile, m_hubName);
    m_client->fetchSecureNatOption(m_profile, m_hubName);
    m_client->fetchSecureNatStatus(m_profile, m_hubName);
}

void HubManageDialog::updateButtonStates()
{
    const bool hasUser = (m_userTable->currentRow() >= 0);
    m_editUserBtn->setEnabled(hasUser);
    m_deleteUserBtn->setEnabled(hasUser);

    const bool hasGroup = (m_groupTable->currentRow() >= 0);
    m_editGroupBtn->setEnabled(hasGroup);
    m_deleteGroupBtn->setEnabled(hasGroup);

    const bool hasSession = (m_sessionTable->currentRow() >= 0);
    m_disconnectSessionBtn->setEnabled(hasSession);

    m_deleteCaBtn->setEnabled(m_caTable->currentRow() >= 0);
}

// ============================================================================
// Users Tab Slots & Editor
// ============================================================================

void HubManageDialog::onCreateUser()
{
    openUserEditor(false);
}

void HubManageDialog::onEditUser()
{
    if (m_userTable->currentRow() >= 0)
        openUserEditor(true);
}

void HubManageDialog::onDeleteUser()
{
    const int row = m_userTable->currentRow();
    if (row < 0 || row >= m_users.size())
        return;

    const QString userName = m_users[row].name;
    if (QMessageBox::warning(this, tr("Confirm User Deletion"),
                             tr("Are you sure you want to delete user \"%1\"?").arg(userName),
                             QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes)
    {
        m_client->deleteUser(m_profile, m_hubName, userName);
    }
}

void HubManageDialog::openUserEditor(bool isEdit)
{
    UserSummary existing;
    if (isEdit)
    {
        const int row = m_userTable->currentRow();
        if (row < 0 || row >= m_users.size())
            return;
        existing = m_users[row];
    }

    QDialog dlg(this);
    dlg.setWindowTitle(isEdit ? tr("Edit User - %1").arg(existing.name) : tr("Create New User"));
    dlg.resize(480, 340);

    auto *layout = new QVBoxLayout(&dlg);
    auto *form = new QFormLayout();

    auto *nameEdit = new QLineEdit();
    nameEdit->setPlaceholderText(tr("e.g. alice"));
    if (isEdit)
    {
        nameEdit->setText(existing.name);
        nameEdit->setReadOnly(true);
    }

    auto *realnameEdit = new QLineEdit(existing.realname);
    auto *noteEdit = new QLineEdit(existing.note);

    // Group selection dropdown populated from EnumGroup
    auto *groupCombo = new QComboBox();
    groupCombo->addItem(tr("(None)"), QString());
    for (const auto &g : m_groups)
    {
        groupCombo->addItem(g.name, g.name);
    }
    if (!existing.groupName.isEmpty())
    {
        const int gIdx = groupCombo->findData(existing.groupName);
        if (gIdx >= 0)
        {
            groupCombo->setCurrentIndex(gIdx);
        }
        else
        {
            groupCombo->addItem(existing.groupName, existing.groupName);
            groupCombo->setCurrentIndex(groupCombo->count() - 1);
        }
    }

    // All 6 SoftEther authentication methods
    auto *authCombo = new QComboBox();
    authCombo->addItem(tr("Password Authentication"), 1);
    authCombo->addItem(tr("Anonymous Authentication"), 0);
    authCombo->addItem(tr("User Certificate Authentication"), 2);
    authCombo->addItem(tr("Root (Signed) Certificate Authentication"), 3);
    authCombo->addItem(tr("RADIUS Authentication"), 4);
    authCombo->addItem(tr("NT Domain Authentication"), 5);

    form->addRow(tr("User Name:"), nameEdit);
    form->addRow(tr("Full Name:"), realnameEdit);
    form->addRow(tr("Group:"), groupCombo);
    form->addRow(tr("Note:"), noteEdit);
    form->addRow(tr("Authentication Method:"), authCombo);
    layout->addLayout(form);

    // Auth method specific parameter stack
    auto *authStack = new QStackedWidget();

    // Page 0: Password (authType == 1)
    auto *pwPage = new QWidget();
    auto *pwForm = new QFormLayout(pwPage);
    auto *pwEdit = new QLineEdit();
    pwEdit->setEchoMode(QLineEdit::Password);
    pwEdit->setPlaceholderText(isEdit ? tr("(Leave blank to keep existing password)") : tr("Enter password"));
    pwForm->addRow(tr("Password:"), pwEdit);
    authStack->addWidget(pwPage);

    // Page 1: User Certificate (authType == 2)
    auto *userCertPage = new QWidget();
    auto *userCertLayout = new QVBoxLayout(userCertPage);
    auto *certPickRow = new QHBoxLayout();
    auto *loadCertBtn = new QPushButton(tr("Load Certificate (.crt / .pem)..."));
    auto *createCertBtn = new QPushButton(tr("Create New Certificate..."));
    auto *certInfoLabel = new QLabel(isEdit && existing.authType == 2
                                         ? tr("Existing user certificate registered on server.")
                                         : tr("No certificate file selected."));
    certInfoLabel->setWordWrap(true);
    certPickRow->addWidget(loadCertBtn);
    certPickRow->addWidget(createCertBtn);
    certPickRow->addStretch();
    userCertLayout->addLayout(certPickRow);
    userCertLayout->addWidget(certInfoLabel);
    authStack->addWidget(userCertPage);

    QByteArray loadedCertDer;
    connect(loadCertBtn, &QPushButton::clicked, &dlg, [&]()
    {
        const QString path = QFileDialog::getOpenFileName(
            &dlg,
            tr("Select Client X.509 Certificate"),
            QString(),
            tr("Certificate Files (*.crt *.cer *.pem *.der);;All Files (*)"));
        if (path.isEmpty())
            return;

        QFile f(path);
        if (!f.open(QIODevice::ReadOnly))
        {
            QMessageBox::critical(&dlg, tr("File Error"), tr("Failed to open file: %1").arg(f.errorString()));
            return;
        }

        const QByteArray raw = f.readAll();
        QSslCertificate cert(raw, QSsl::Pem);
        if (cert.isNull())
            cert = QSslCertificate(raw, QSsl::Der);

        if (cert.isNull())
        {
            QMessageBox::warning(&dlg, tr("Invalid Certificate"),
                                 tr("Could not parse the selected file as a valid X.509 certificate."));
            return;
        }

        loadedCertDer = cert.toDer();
        const QString cn = cert.subjectInfo(QSslCertificate::CommonName).join(", ");
        certInfoLabel->setText(tr("Loaded: CN=%1 (Expires: %2)")
                                   .arg(cn.isEmpty() ? tr("(None)") : cn,
                                        cert.expiryDate().toString(Qt::ISODate)));
    });

    connect(createCertBtn, &QPushButton::clicked, &dlg, [&]()
    {
        QDialog genDlg(&dlg);
        genDlg.setWindowTitle(tr("Create New User Certificate"));
        genDlg.resize(420, 220);

        auto *gLayout = new QVBoxLayout(&genDlg);
        auto *gForm = new QFormLayout();

        auto *cnEdit = new QLineEdit(nameEdit->text().trimmed());
        auto *orgEdit = new QLineEdit();
        orgEdit->setPlaceholderText(tr("Optional"));
        auto *daysSpin = new QSpinBox();
        daysSpin->setRange(1, 36500);
        daysSpin->setValue(3650);
        daysSpin->setSuffix(tr(" days"));
        auto *p12PassEdit = new QLineEdit();
        p12PassEdit->setEchoMode(QLineEdit::Password);
        p12PassEdit->setPlaceholderText(tr("Optional password for .p12 file"));

        gForm->addRow(tr("Common Name (CN):"), cnEdit);
        gForm->addRow(tr("Organization (O):"), orgEdit);
        gForm->addRow(tr("Validity Period:"), daysSpin);
        gForm->addRow(tr("PKCS#12 Password:"), p12PassEdit);
        gLayout->addLayout(gForm);

        auto *gBtns = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        connect(gBtns, &QDialogButtonBox::accepted, &genDlg, &QDialog::accept);
        connect(gBtns, &QDialogButtonBox::rejected, &genDlg, &QDialog::reject);
        gLayout->addWidget(gBtns);

        if (genDlg.exec() != QDialog::Accepted)
            return;

        const QString cn = cnEdit->text().trimmed();
        if (cn.isEmpty())
        {
            QMessageBox::warning(&genDlg, tr("Input Error"), tr("Common Name (CN) is required."));
            return;
        }

        const auto generated = generateClientCertificate(cn, orgEdit->text().trimmed(),
                                                         daysSpin->value(), p12PassEdit->text());
        if (!generated.ok)
        {
            QMessageBox::critical(&genDlg, tr("Certificate Generation Error"), generated.errorString);
            return;
        }

        // Save client private key + cert (.p12 or .crt/.key) for client device distribution
        const QString defaultBase = QString("%1_client").arg(cn);
        QString selectedFilter;
        const QString savePath = QFileDialog::getSaveFileName(
            &genDlg,
            tr("Save Client Certificate & Private Key for Client Device"),
            defaultBase + ".p12",
            tr("PKCS#12 Bundle (*.p12);;PEM Certificate + Key (*.crt)"),
            &selectedFilter);

        if (!savePath.isEmpty())
        {
            if (savePath.endsWith(".p12", Qt::CaseInsensitive) || selectedFilter.contains("*.p12"))
            {
                QFile f(savePath);
                if (f.open(QIODevice::WriteOnly))
                {
                    f.write(generated.pkcs12Der);
                    f.close();
                }
            }
            else
            {
                QString crtPath = savePath;
                if (!crtPath.endsWith(".crt", Qt::CaseInsensitive) && !crtPath.endsWith(".pem", Qt::CaseInsensitive))
                    crtPath += ".crt";
                const QString keyPath = crtPath.left(crtPath.lastIndexOf('.')) + ".key";

                QFile fc(crtPath);
                if (fc.open(QIODevice::WriteOnly))
                {
                    fc.write(generated.certPem);
                    fc.close();
                }
                QFile fk(keyPath);
                if (fk.open(QIODevice::WriteOnly))
                {
                    fk.write(generated.keyPem);
                    fk.close();
                }
            }
        }

        loadedCertDer = generated.certDer;
        const QSslCertificate parsed(loadedCertDer, QSsl::Der);
        certInfoLabel->setText(tr("Generated & Ready: CN=%1 (Expires: %2)")
                                   .arg(cn, parsed.expiryDate().toString(Qt::ISODate)));
    });

    // Page 2: Root Certificate CN restriction (authType == 3)
    auto *rootCertPage = new QWidget();
    auto *rootCertForm = new QFormLayout(rootCertPage);
    auto *rootCnEdit = new QLineEdit();
    rootCnEdit->setPlaceholderText(tr("Optional: Restrict to specific Subject Common Name (CN)"));
    rootCertForm->addRow(tr("Certificate CN:"), rootCnEdit);
    authStack->addWidget(rootCertPage);

    // Page 3: No extra parameters (Anonymous / RADIUS / NT Domain)
    auto *noParamPage = new QWidget();
    auto *noParamLayout = new QVBoxLayout(noParamPage);
    auto *noParamLabel = new QLabel();
    noParamLabel->setWordWrap(true);
    noParamLayout->addWidget(noParamLabel);
    authStack->addWidget(noParamPage);

    layout->addWidget(authStack);

    auto syncAuthUi = [&]()
    {
        const quint32 type = authCombo->currentData().toUInt();
        if (type == 1)
        {
            authStack->setCurrentIndex(0);
        }
        else if (type == 2)
        {
            authStack->setCurrentIndex(1);
        }
        else if (type == 3)
        {
            authStack->setCurrentIndex(2);
        }
        else
        {
            authStack->setCurrentIndex(3);
            if (type == 0)
                noParamLabel->setText(tr("Anonymous authentication requires no password or certificate."));
            else if (type == 4)
                noParamLabel->setText(tr("Authenticates against the RADIUS server configured on this Virtual HUB."));
            else if (type == 5)
                noParamLabel->setText(tr("Authenticates against Windows NT / Active Directory domain (Windows server only)."));
        }
    };

    connect(authCombo, &QComboBox::currentIndexChanged, &dlg, syncAuthUi);

    if (isEdit)
    {
        const int aIdx = authCombo->findData(existing.authType);
        if (aIdx >= 0)
            authCombo->setCurrentIndex(aIdx);
    }
    syncAuthUi();

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    layout->addWidget(buttons);

    if (dlg.exec() != QDialog::Accepted)
        return;

    const QString userName = nameEdit->text().trimmed();
    if (userName.isEmpty())
    {
        QMessageBox::warning(this, tr("Input Error"), tr("Please enter a user name."));
        return;
    }

    const quint32 authType = authCombo->currentData().toUInt();
    if (authType == 2 && !isEdit && loadedCertDer.isEmpty())
    {
        QMessageBox::warning(this, tr("Input Error"),
                             tr("Please load a client certificate file for User Certificate authentication."));
        return;
    }

    UserEditRequest req;
    req.hubName            = m_hubName;
    req.name               = userName;
    req.groupName          = groupCombo->currentData().toString();
    req.realname           = realnameEdit->text().trimmed();
    req.note               = noteEdit->text().trimmed();
    req.authType           = authType;
    req.password           = pwEdit->text();
    req.updatePassword     = !pwEdit->text().isEmpty() || !isEdit;
    req.userCertDer        = loadedCertDer;
    req.rootCertCommonName = rootCnEdit->text().trimmed();

    m_client->saveUserFull(m_profile, isEdit, req);
}

// ============================================================================
// Groups Tab Slots & Editor
// ============================================================================

void HubManageDialog::onCreateGroup()
{
    openGroupEditor(false);
}

void HubManageDialog::onEditGroup()
{
    if (m_groupTable->currentRow() >= 0)
        openGroupEditor(true);
}

void HubManageDialog::onDeleteGroup()
{
    const int row = m_groupTable->currentRow();
    if (row < 0 || row >= m_groups.size())
        return;

    const QString groupName = m_groups[row].name;
    if (QMessageBox::warning(this, tr("Confirm Group Deletion"),
                             tr("Are you sure you want to delete group \"%1\"?").arg(groupName),
                             QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes)
    {
        m_client->deleteGroup(m_profile, m_hubName, groupName);
    }
}

void HubManageDialog::openGroupEditor(bool isEdit)
{
    GroupSummary existing;
    if (isEdit)
    {
        const int row = m_groupTable->currentRow();
        if (row < 0 || row >= m_groups.size())
            return;
        existing = m_groups[row];
    }

    QDialog dlg(this);
    dlg.setWindowTitle(isEdit ? tr("Edit Group - %1").arg(existing.name) : tr("Create New Group"));
    dlg.resize(420, 200);

    auto *layout = new QVBoxLayout(&dlg);
    auto *form = new QFormLayout();

    auto *nameEdit = new QLineEdit();
    nameEdit->setPlaceholderText(tr("e.g. admins"));
    if (isEdit)
    {
        nameEdit->setText(existing.name);
        nameEdit->setReadOnly(true);
    }

    auto *realnameEdit = new QLineEdit(existing.realname);
    auto *noteEdit = new QLineEdit(existing.note);

    form->addRow(tr("Group Name:"), nameEdit);
    form->addRow(tr("Full Name:"), realnameEdit);
    form->addRow(tr("Description:"), noteEdit);
    layout->addLayout(form);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    layout->addWidget(buttons);

    if (dlg.exec() != QDialog::Accepted)
        return;

    const QString groupName = nameEdit->text().trimmed();
    if (groupName.isEmpty())
    {
        QMessageBox::warning(this, tr("Input Error"), tr("Please enter a group name."));
        return;
    }

    if (isEdit)
        m_client->updateGroup(m_profile, m_hubName, groupName, realnameEdit->text().trimmed(), noteEdit->text().trimmed());
    else
        m_client->createGroup(m_profile, m_hubName, groupName, realnameEdit->text().trimmed(), noteEdit->text().trimmed());
}

// ============================================================================
// Sessions Tab Slots
// ============================================================================

void HubManageDialog::onDisconnectSession()
{
    const int row = m_sessionTable->currentRow();
    if (row < 0)
        return;

    const QString sessionName = m_sessionTable->item(row, 0)->text();
    if (QMessageBox::warning(this, tr("Confirm Session Disconnect"),
                             tr("Disconnect active session \"%1\"?").arg(sessionName),
                             QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes)
    {
        m_client->deleteSession(m_profile, m_hubName, sessionName);
    }
}

// ============================================================================
// Auth Settings Tab Slots (RADIUS & Trusted Root CA)
// ============================================================================

void HubManageDialog::onSaveRadius()
{
    HubRadiusConfig cfg;
    if (m_useRadiusCheck->isChecked())
    {
        cfg.radiusServerName = m_radiusHostEdit->text().trimmed();
        if (cfg.radiusServerName.isEmpty())
        {
            QMessageBox::warning(this, tr("Input Error"), tr("Please enter a RADIUS server host name or IP."));
            return;
        }
        cfg.radiusPort          = static_cast<quint32>(m_radiusPortSpin->value());
        cfg.radiusSecret        = m_radiusSecretEdit->text();
        cfg.radiusRetryInterval = static_cast<quint32>(m_radiusRetrySpin->value());
    }
    else
    {
        cfg.radiusServerName    = QString();
        cfg.radiusPort          = 1812;
        cfg.radiusSecret        = QString();
        cfg.radiusRetryInterval = 500;
    }

    m_statusLabel->setText(tr("Saving RADIUS settings..."));
    m_client->saveHubRadius(m_profile, m_hubName, cfg);
}

void HubManageDialog::onAddHubCa()
{
    const QString path = QFileDialog::getOpenFileName(
        this,
        tr("Select Trusted Root CA Certificate"),
        QString(),
        tr("Certificate Files (*.crt *.cer *.pem *.der);;All Files (*)"));
    if (path.isEmpty())
        return;

    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
    {
        QMessageBox::critical(this, tr("File Error"), tr("Failed to open file: %1").arg(f.errorString()));
        return;
    }

    const QByteArray raw = f.readAll();
    QSslCertificate cert(raw, QSsl::Pem);
    if (cert.isNull())
        cert = QSslCertificate(raw, QSsl::Der);

    if (cert.isNull())
    {
        QMessageBox::warning(this, tr("Invalid Certificate"),
                             tr("Could not parse the selected file as a valid X.509 certificate."));
        return;
    }

    m_client->addHubCa(m_profile, m_hubName, cert.toDer());
}

void HubManageDialog::onDeleteHubCa()
{
    const int row = m_caTable->currentRow();
    if (row < 0 || row >= m_caList.size())
        return;

    const auto &ca = m_caList[row];
    if (QMessageBox::warning(this, tr("Confirm CA Deletion"),
                             tr("Remove trusted CA certificate \"%1\"?").arg(ca.subjectName),
                             QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes)
    {
        m_client->deleteHubCa(m_profile, m_hubName, ca.key);
    }
}

// ============================================================================
// SecureNAT Tab Slots
// ============================================================================

void HubManageDialog::onEnableSecureNat()
{
    if (QMessageBox::question(
            this,
            tr("Enable SecureNAT"),
            tr("Enable SecureNAT (Virtual NAT and Virtual DHCP Server) on Virtual HUB \"%1\"?\n"
               "Warning: Do not enable SecureNAT if this Virtual HUB is already bridged to a physical LAN "
               "with an active DHCP server, as it may cause IP conflicts.").arg(m_hubName),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No) == QMessageBox::Yes)
    {
        m_client->setSecureNatEnabled(m_profile, m_hubName, true);
    }
}

void HubManageDialog::onDisableSecureNat()
{
    if (QMessageBox::question(
            this,
            tr("Disable SecureNAT"),
            tr("Disable SecureNAT on Virtual HUB \"%1\"?").arg(m_hubName),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No) == QMessageBox::Yes)
    {
        m_client->setSecureNatEnabled(m_profile, m_hubName, false);
    }
}

void HubManageDialog::onSaveSecureNatOption()
{
    SecureNatOption opt;
    opt.macAddress            = m_snatMacEdit->text().trimmed();
    opt.ipAddress             = m_snatIpEdit->text().trimmed();
    opt.mask                  = m_snatMaskEdit->text().trimmed();

    opt.useNat                = m_snatUseNatCheck->isChecked();
    opt.mtu                   = static_cast<quint32>(m_snatMtuSpin->value());
    opt.natTcpTimeout         = static_cast<quint32>(m_snatTcpTimeoutSpin->value());
    opt.natUdpTimeout         = static_cast<quint32>(m_snatUdpTimeoutSpin->value());
    opt.saveLog               = m_snatSaveLogCheck->isChecked();

    opt.useDhcp               = m_snatUseDhcpCheck->isChecked();
    opt.dhcpLeaseIPStart      = m_snatDhcpStartEdit->text().trimmed();
    opt.dhcpLeaseIPEnd        = m_snatDhcpEndEdit->text().trimmed();
    opt.dhcpSubnetMask        = m_snatDhcpMaskEdit->text().trimmed();
    opt.dhcpExpireTimeSpan    = static_cast<quint32>(m_snatDhcpExpireSpin->value());
    opt.dhcpGatewayAddress    = m_snatDhcpGwEdit->text().trimmed();
    opt.dhcpDnsServerAddress  = m_snatDhcpDns1Edit->text().trimmed();
    opt.dhcpDnsServerAddress2 = m_snatDhcpDns2Edit->text().trimmed();
    opt.dhcpDomainName        = m_snatDhcpDomainEdit->text().trimmed();
    opt.dhcpPushRoutes        = m_snatDhcpRoutesEdit->text().trimmed();

    m_statusLabel->setText(tr("Saving SecureNAT settings..."));
    m_client->saveSecureNatOption(m_profile, m_hubName, opt);
}
