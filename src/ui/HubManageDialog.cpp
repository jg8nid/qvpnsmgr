// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "HubManageDialog.h"
#include "PasswordEdit.h"
#include "RpcStatus.h"
#include "CrlDialog.h"
#include "SoftEtherHubOptionTable.h"

#include <memory>

#include <QAbstractItemView>
#include <QButtonGroup>
#include <QByteArray>
#include <QComboBox>
#include <QDateTime>
#include <QDateTimeEdit>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QHash>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIODevice>
#include <QItemSelectionModel>
#include <QLineEdit>
#include <QList>
#include <QLocale>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QRegularExpression>
#include <QScrollArea>
#include <QSizePolicy>
#include <QSpinBox>
#include <QSslCertificate>
#include <QStackedWidget>
#include <QStandardItemModel>
#include <QString>
#include <QStringList>
#include <QTabWidget>
#include <QToolButton>
#include <QVBoxLayout>
#include <QVariant>
#include <QWidget>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

namespace
{
    // Keep existing selections visible when the server cannot apply them.
    void disableChoice(QComboBox *combo, int value, const QString &reason)
    {
        auto *model = qobject_cast<QStandardItemModel *>(combo->model());
        if (model)
        {
            if (auto *item = model->item(combo->findData(value)))
            {
                item->setToolTip(reason);
                item->setEnabled(false);
            }
        }
    }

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
        bool ok = false;
        QByteArray certDer;
        QByteArray certPem;
        QByteArray keyPem;
        QByteArray pkcs12Der;
        QString errorString;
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

    class PolicyEditorWidget : public QWidget
    {
    public:
        explicit PolicyEditorWidget(const SecurityPolicy &initial, QWidget *parent = nullptr)
            : QWidget(parent)
        {
            auto *rootLayout = new QVBoxLayout(this);

            m_usePolicyCheck = new QCheckBox(QObject::tr("Enable Security Policy for this User / Group"));
            m_usePolicyCheck->setChecked(initial.usePolicy);
            rootLayout->addWidget(m_usePolicyCheck);

            auto *scroll = new QScrollArea();
            scroll->setWidgetResizable(true);
            auto *container = new QWidget();
            auto *form = new QFormLayout(container);

            m_accessCheck = new QCheckBox(QObject::tr("Allow VPN Access (Access)"));
            m_ver3Check = new QCheckBox(QObject::tr("Enable SoftEther VPN 3.0/4.0 Policy Extensions (Ver3)"));
            m_fixPasswordCheck = new QCheckBox(QObject::tr("Deny User from Changing Password (FixPassword)"));
            m_noSavePasswordCheck = new QCheckBox(QObject::tr("Deny Client from Saving Password (NoSavePassword)"));

            m_accessCheck->setChecked(initial.access);
            m_ver3Check->setChecked(true);
            m_ver3Check->setEnabled(false);
            m_ver3Check->setToolTip(QObject::tr("Always enabled by SoftEther VPN 4.x Server when Security Policy is active."));
            m_fixPasswordCheck->setChecked(initial.fixPassword);
            m_noSavePasswordCheck->setChecked(initial.noSavePassword);

            m_multiLoginsSpin = new QSpinBox();
            m_multiLoginsSpin->setRange(0, 10000);
            m_multiLoginsSpin->setSpecialValueText(QObject::tr("0 (Unlimited)"));
            m_multiLoginsSpin->setValue(static_cast<int>(initial.multiLogins));

            m_maxConnSpin = new QSpinBox();
            m_maxConnSpin->setRange(1, 32);
            m_maxConnSpin->setValue(static_cast<int>(initial.maxConnection > 0 ? initial.maxConnection : 32));

            m_timeoutSpin = new QSpinBox();
            m_timeoutSpin->setRange(5, 3600);
            m_timeoutSpin->setSuffix(QObject::tr(" sec"));
            m_timeoutSpin->setValue(static_cast<int>(initial.timeOut > 0 ? initial.timeOut : 20));

            m_autoDiscSpin = new QSpinBox();
            m_autoDiscSpin->setRange(0, 86400);
            m_autoDiscSpin->setSpecialValueText(QObject::tr("0 (Disabled)"));
            m_autoDiscSpin->setSuffix(QObject::tr(" sec"));
            m_autoDiscSpin->setValue(static_cast<int>(initial.autoDisconnect));

            m_maxUploadSpin = new QSpinBox();
            m_maxUploadSpin->setRange(0, 1000000000);
            m_maxUploadSpin->setSpecialValueText(QObject::tr("0 (Unlimited)"));
            m_maxUploadSpin->setSuffix(QObject::tr(" bps"));
            m_maxUploadSpin->setValue(static_cast<int>(initial.maxUpload));

            m_maxDownloadSpin = new QSpinBox();
            m_maxDownloadSpin->setRange(0, 1000000000);
            m_maxDownloadSpin->setSpecialValueText(QObject::tr("0 (Unlimited)"));
            m_maxDownloadSpin->setSuffix(QObject::tr(" bps"));
            m_maxDownloadSpin->setValue(static_cast<int>(initial.maxDownload));

            m_dhcpFilterCheck = new QCheckBox(QObject::tr("Filter All DHCPv4 Packets (DHCPFilter)"));
            m_dhcpForceCheck = new QCheckBox(QObject::tr("Force DHCP-Assigned IPv4 Only (DHCPForce)"));
            m_dhcpNoServerCheck = new QCheckBox(QObject::tr("Deny Acting as DHCPv4 Server (DHCPNoServer)"));
            m_dhcpV6FilterCheck = new QCheckBox(QObject::tr("Filter All DHCPv6 Packets (DHCPv6Filter)"));
            m_dhcpV6NoServerCheck = new QCheckBox(QObject::tr("Deny Acting as DHCPv6 Server (DHCPv6NoServer)"));
            m_checkIpCheck = new QCheckBox(QObject::tr("Deny IPv4 Spoofing (CheckIP)"));
            m_checkIpv6Check = new QCheckBox(QObject::tr("Deny IPv6 Spoofing (CheckIPv6)"));
            m_checkMacCheck = new QCheckBox(QObject::tr("Deny MAC Spoofing (CheckMac)"));
            m_arpDhcpOnlyCheck = new QCheckBox(QObject::tr("Allow ARP / DHCP Packets Only (ArpDhcpOnly)"));

            m_dhcpFilterCheck->setChecked(initial.dhcpFilter);
            m_dhcpForceCheck->setChecked(initial.dhcpForce);
            m_dhcpNoServerCheck->setChecked(initial.dhcpNoServer);
            m_dhcpV6FilterCheck->setChecked(initial.dhcpV6Filter);
            m_dhcpV6NoServerCheck->setChecked(initial.dhcpV6NoServer);
            m_checkIpCheck->setChecked(initial.checkIp);
            m_checkIpv6Check->setChecked(initial.checkIpv6);
            m_checkMacCheck->setChecked(initial.checkMac);
            m_arpDhcpOnlyCheck->setChecked(initial.arpDhcpOnly);

            m_maxIpSpin = new QSpinBox();
            m_maxIpSpin->setRange(0, 10000);
            m_maxIpSpin->setSpecialValueText(QObject::tr("0 (Unlimited)"));
            m_maxIpSpin->setValue(static_cast<int>(initial.maxIp));

            m_maxIpv6Spin = new QSpinBox();
            m_maxIpv6Spin->setRange(0, 10000);
            m_maxIpv6Spin->setSpecialValueText(QObject::tr("0 (Unlimited)"));
            m_maxIpv6Spin->setValue(static_cast<int>(initial.maxIpv6));

            m_maxMacSpin = new QSpinBox();
            m_maxMacSpin->setRange(0, 10000);
            m_maxMacSpin->setSpecialValueText(QObject::tr("0 (Unlimited)"));
            m_maxMacSpin->setValue(static_cast<int>(initial.maxMac));

            m_noBridgeCheck = new QCheckBox(QObject::tr("Deny Bridge Operation (NoBridge)"));
            m_noRoutingCheck = new QCheckBox(QObject::tr("Deny IPv4 Routing (NoRouting)"));
            m_noRoutingV6Check = new QCheckBox(QObject::tr("Deny IPv6 Routing (NoRoutingV6)"));
            m_noServerCheck = new QCheckBox(QObject::tr("Deny Acting as IPv4 Server (NoServer)"));
            m_noServerV6Check = new QCheckBox(QObject::tr("Deny Acting as IPv6 Server (NoServerV6)"));
            m_privacyCheck = new QCheckBox(QObject::tr("Privacy Filter: Block Client-to-Client Traffic (PrivacyFilter)"));
            m_monitorCheck = new QCheckBox(QObject::tr("Allow Monitoring Mode (MonitorPort)"));
            m_noBcastLimCheck = new QCheckBox(QObject::tr("Disable Broadcast Limiter (NoBroadcastLimiter)"));
            m_noQosCheck = new QCheckBox(QObject::tr("Disable VoIP / QoS (NoQoS)"));

            m_noBridgeCheck->setChecked(initial.noBridge);
            m_noRoutingCheck->setChecked(initial.noRouting);
            m_noRoutingV6Check->setChecked(initial.noRoutingV6);
            m_noServerCheck->setChecked(initial.noServer);
            m_noServerV6Check->setChecked(initial.noServerV6);
            m_privacyCheck->setChecked(initial.privacyFilter);
            m_monitorCheck->setChecked(initial.monitorPort);
            m_noBcastLimCheck->setChecked(initial.noBroadcastLimiter);
            m_noQosCheck->setChecked(initial.noQoS);

            m_vlanSpin = new QSpinBox();
            m_vlanSpin->setRange(0, 4095);
            m_vlanSpin->setSpecialValueText(QObject::tr("0 (Disabled)"));
            m_vlanSpin->setValue(static_cast<int>(initial.vlanId));

            m_filterIpv4Check = new QCheckBox(QObject::tr("Filter All IPv4 Packets (FilterIPv4)"));
            m_filterIpv6Check = new QCheckBox(QObject::tr("Filter All IPv6 Packets (FilterIPv6)"));
            m_filterNonIpCheck = new QCheckBox(QObject::tr("Filter All Non-IP Packets (FilterNonIP)"));
            m_raFilterCheck = new QCheckBox(QObject::tr("Filter IPv6 Router Advertisements (RAFilter)"));
            m_rsRaFilterCheck = new QCheckBox(QObject::tr("Filter IPv6 RS and RA Packets (RSandRAFilter)"));
            m_noIpv6RaCheck = new QCheckBox(QObject::tr("Remove Default Router in IPv6 RA (NoIPv6DefaultRouterInRA)"));
            m_noIpv6RaV6Check = new QCheckBox(QObject::tr("Remove Default Router in RA when IPv6 Used"));

            m_filterIpv4Check->setChecked(initial.filterIpv4);
            m_filterIpv6Check->setChecked(initial.filterIpv6);
            m_filterNonIpCheck->setChecked(initial.filterNonIp);
            m_raFilterCheck->setChecked(initial.raFilter);
            m_rsRaFilterCheck->setChecked(initial.rsAndRaFilter);
            m_noIpv6RaCheck->setChecked(initial.noIpv6DefaultRouterInRa);
            m_noIpv6RaV6Check->setChecked(initial.noIpv6DefaultRouterInRaWhenIpv6);

            form->addRow(QString(), m_accessCheck);
            form->addRow(QString(), m_ver3Check);
            form->addRow(QString(), m_fixPasswordCheck);
            form->addRow(QString(), m_noSavePasswordCheck);
            form->addRow(QObject::tr("Max Concurrent Logins:"), m_multiLoginsSpin);
            form->addRow(QObject::tr("Max TCP Connections:"), m_maxConnSpin);
            form->addRow(QObject::tr("Communication Timeout:"), m_timeoutSpin);
            form->addRow(QObject::tr("Auto Disconnect Idle:"), m_autoDiscSpin);
            form->addRow(QObject::tr("Upload Bandwidth Limit:"), m_maxUploadSpin);
            form->addRow(QObject::tr("Download Bandwidth Limit:"), m_maxDownloadSpin);
            form->addRow(QString(), m_dhcpFilterCheck);
            form->addRow(QString(), m_dhcpForceCheck);
            form->addRow(QString(), m_dhcpNoServerCheck);
            form->addRow(QString(), m_dhcpV6FilterCheck);
            form->addRow(QString(), m_dhcpV6NoServerCheck);
            form->addRow(QString(), m_checkIpCheck);
            form->addRow(QString(), m_checkIpv6Check);
            form->addRow(QString(), m_checkMacCheck);
            form->addRow(QString(), m_arpDhcpOnlyCheck);
            form->addRow(QObject::tr("Max IPv4 Addresses:"), m_maxIpSpin);
            form->addRow(QObject::tr("Max IPv6 Addresses:"), m_maxIpv6Spin);
            form->addRow(QObject::tr("Max MAC Addresses:"), m_maxMacSpin);
            form->addRow(QString(), m_noBridgeCheck);
            form->addRow(QString(), m_noRoutingCheck);
            form->addRow(QString(), m_noRoutingV6Check);
            form->addRow(QString(), m_noServerCheck);
            form->addRow(QString(), m_noServerV6Check);
            form->addRow(QString(), m_privacyCheck);
            form->addRow(QString(), m_monitorCheck);
            form->addRow(QString(), m_noBcastLimCheck);
            form->addRow(QString(), m_noQosCheck);
            form->addRow(QObject::tr("Force VLAN ID (IEEE 802.1Q):"), m_vlanSpin);
            form->addRow(QString(), m_filterIpv4Check);
            form->addRow(QString(), m_filterIpv6Check);
            form->addRow(QString(), m_filterNonIpCheck);
            form->addRow(QString(), m_raFilterCheck);
            form->addRow(QString(), m_rsRaFilterCheck);
            form->addRow(QString(), m_noIpv6RaCheck);
            form->addRow(QString(), m_noIpv6RaV6Check);

            scroll->setWidget(container);
            scroll->setEnabled(initial.usePolicy);
            connect(m_usePolicyCheck, &QCheckBox::toggled, scroll, &QScrollArea::setEnabled);
            rootLayout->addWidget(scroll);
        }

        SecurityPolicy policy() const
        {
            SecurityPolicy p;
            p.usePolicy = m_usePolicyCheck->isChecked();
            p.access = m_accessCheck->isChecked();
            p.ver3 = m_ver3Check->isChecked();
            p.fixPassword = m_fixPasswordCheck->isChecked();
            p.noSavePassword = m_noSavePasswordCheck->isChecked();
            p.multiLogins = static_cast<quint32>(m_multiLoginsSpin->value());
            p.maxConnection = static_cast<quint32>(m_maxConnSpin->value());
            p.timeOut = static_cast<quint32>(m_timeoutSpin->value());
            p.autoDisconnect = static_cast<quint32>(m_autoDiscSpin->value());
            p.maxUpload = static_cast<quint32>(m_maxUploadSpin->value());
            p.maxDownload = static_cast<quint32>(m_maxDownloadSpin->value());
            p.dhcpFilter = m_dhcpFilterCheck->isChecked();
            p.dhcpForce = m_dhcpForceCheck->isChecked();
            p.dhcpNoServer = m_dhcpNoServerCheck->isChecked();
            p.dhcpV6Filter = m_dhcpV6FilterCheck->isChecked();
            p.dhcpV6NoServer = m_dhcpV6NoServerCheck->isChecked();
            p.checkIp = m_checkIpCheck->isChecked();
            p.checkIpv6 = m_checkIpv6Check->isChecked();
            p.checkMac = m_checkMacCheck->isChecked();
            p.arpDhcpOnly = m_arpDhcpOnlyCheck->isChecked();
            p.maxIp = static_cast<quint32>(m_maxIpSpin->value());
            p.maxIpv6 = static_cast<quint32>(m_maxIpv6Spin->value());
            p.maxMac = static_cast<quint32>(m_maxMacSpin->value());
            p.noBridge = m_noBridgeCheck->isChecked();
            p.noRouting = m_noRoutingCheck->isChecked();
            p.noRoutingV6 = m_noRoutingV6Check->isChecked();
            p.noServer = m_noServerCheck->isChecked();
            p.noServerV6 = m_noServerV6Check->isChecked();
            p.privacyFilter = m_privacyCheck->isChecked();
            p.monitorPort = m_monitorCheck->isChecked();
            p.noBroadcastLimiter = m_noBcastLimCheck->isChecked();
            p.noQoS = m_noQosCheck->isChecked();
            p.vlanId = static_cast<quint32>(m_vlanSpin->value());
            p.filterIpv4 = m_filterIpv4Check->isChecked();
            p.filterIpv6 = m_filterIpv6Check->isChecked();
            p.filterNonIp = m_filterNonIpCheck->isChecked();
            p.raFilter = m_raFilterCheck->isChecked();
            p.rsAndRaFilter = m_rsRaFilterCheck->isChecked();
            p.noIpv6DefaultRouterInRa = m_noIpv6RaCheck->isChecked();
            p.noIpv6DefaultRouterInRaWhenIpv6 = m_noIpv6RaV6Check->isChecked();
            return p;
        }

    private:
        QCheckBox *m_usePolicyCheck = nullptr;
        QCheckBox *m_accessCheck = nullptr;
        QCheckBox *m_ver3Check = nullptr;
        QCheckBox *m_fixPasswordCheck = nullptr;
        QCheckBox *m_noSavePasswordCheck = nullptr;
        QSpinBox *m_multiLoginsSpin = nullptr;
        QSpinBox *m_maxConnSpin = nullptr;
        QSpinBox *m_timeoutSpin = nullptr;
        QSpinBox *m_autoDiscSpin = nullptr;
        QSpinBox *m_maxUploadSpin = nullptr;
        QSpinBox *m_maxDownloadSpin = nullptr;
        QCheckBox *m_dhcpFilterCheck = nullptr;
        QCheckBox *m_dhcpForceCheck = nullptr;
        QCheckBox *m_dhcpNoServerCheck = nullptr;
        QCheckBox *m_dhcpV6FilterCheck = nullptr;
        QCheckBox *m_dhcpV6NoServerCheck = nullptr;
        QCheckBox *m_checkIpCheck = nullptr;
        QCheckBox *m_checkIpv6Check = nullptr;
        QCheckBox *m_checkMacCheck = nullptr;
        QCheckBox *m_arpDhcpOnlyCheck = nullptr;
        QSpinBox *m_maxIpSpin = nullptr;
        QSpinBox *m_maxIpv6Spin = nullptr;
        QSpinBox *m_maxMacSpin = nullptr;
        QCheckBox *m_noBridgeCheck = nullptr;
        QCheckBox *m_noRoutingCheck = nullptr;
        QCheckBox *m_noRoutingV6Check = nullptr;
        QCheckBox *m_noServerCheck = nullptr;
        QCheckBox *m_noServerV6Check = nullptr;
        QCheckBox *m_privacyCheck = nullptr;
        QCheckBox *m_monitorCheck = nullptr;
        QCheckBox *m_noBcastLimCheck = nullptr;
        QCheckBox *m_noQosCheck = nullptr;
        QSpinBox *m_vlanSpin = nullptr;
        QCheckBox *m_filterIpv4Check = nullptr;
        QCheckBox *m_filterIpv6Check = nullptr;
        QCheckBox *m_filterNonIpCheck = nullptr;
        QCheckBox *m_raFilterCheck = nullptr;
        QCheckBox *m_rsRaFilterCheck = nullptr;
        QCheckBox *m_noIpv6RaCheck = nullptr;
        QCheckBox *m_noIpv6RaV6Check = nullptr;
    };
} // namespace

// --- Constructor & UI Initialization ---

HubManageDialog::HubManageDialog(SoftEtherRpcClient *client,
                                 const ServerProfile &profile,
                                 const QString &hubName,
                                 const ServerCapabilities &caps,
                                 QWidget *parent)
    : QDialog(parent), m_client(client), m_profile(profile), m_hubName(hubName), m_caps(caps)
{
    setWindowTitle(tr("Manage Virtual HUB - %1 (%2)").arg(m_hubName, m_profile.name));
    resize(840, 520);

    auto *mainLayout = new QVBoxLayout(this);

    auto *topBar = new QHBoxLayout();
    topBar->addWidget(new QLabel(QString("<b>%1:</b> %2").arg(tr("Virtual HUB"), m_hubName.toHtmlEscaped())));
    topBar->addStretch();
    m_hubStatusBtn = new QPushButton(tr("HUB Status..."), this);
    connect(m_hubStatusBtn, &QPushButton::clicked, this, &HubManageDialog::onShowHubStatus);
    topBar->addWidget(m_hubStatusBtn);
    auto *refreshBtn = new QPushButton(tr("Refresh"));
    topBar->addWidget(refreshBtn);
    mainLayout->addLayout(topBar);

    // --- 2-Row Tab Buttons + Stacked Widget (12 Tabs: 6 Top + 6 Bottom) ---
    auto *tabContainer = new QWidget(this);
    auto *tabContainerLayout = new QVBoxLayout(tabContainer);
    tabContainerLayout->setContentsMargins(0, 0, 0, 0);
    tabContainerLayout->setSpacing(4);

    auto *tabGridWidget = new QWidget(tabContainer);
    auto *tabGrid = new QGridLayout(tabGridWidget);
    tabGrid->setContentsMargins(0, 0, 0, 0);
    tabGrid->setHorizontalSpacing(4);
    tabGrid->setVerticalSpacing(4);

    auto *tabBtnGroup = new QButtonGroup(tabContainer);
    tabBtnGroup->setExclusive(true);

    auto *pageStack = new QStackedWidget(tabContainer);

    int row0Col = 0;
    int row1Col = 0;
    auto addMultiRowTab = [&](int row, QWidget *page, const QString &label)
    {
        const int stackIdx = pageStack->addWidget(page);
        auto *btn = new QToolButton(tabGridWidget);
        btn->setText(label);
        btn->setCheckable(true);
        btn->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        btn->setMinimumHeight(28);
        tabBtnGroup->addButton(btn, stackIdx);

        const int col = (row == 0) ? row0Col++ : row1Col++;
        tabGrid->addWidget(btn, row, col);
        tabGrid->setColumnStretch(col, 1);
    };

    QObject::connect(tabBtnGroup, &QButtonGroup::idClicked, pageStack, &QStackedWidget::setCurrentIndex);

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
    m_userTable->setHorizontalHeaderLabels({tr("User Name"), tr("Full Name"), tr("Group"), tr("Auth Method"), tr("Logins"), tr("Transfer Bytes")});
    m_userTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_userTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_userTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_userTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_userTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    m_userTable->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    m_userTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_userTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_userTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    connect(m_userTable, &QTableWidget::itemSelectionChanged,
        this, &HubManageDialog::updateButtonStates);
    connect(m_userTable, &QTableWidget::itemDoubleClicked, this, &HubManageDialog::onEditUser);
    userLayout->addWidget(m_userTable);

    addMultiRowTab(0, userTab, tr("Users"));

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
    m_groupTable->setHorizontalHeaderLabels({tr("Group Name"), tr("Full Name"), tr("Description"), tr("Users"), tr("Transfer Bytes")});
    m_groupTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_groupTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_groupTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_groupTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_groupTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    m_groupTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_groupTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_groupTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    connect(m_groupTable, &QTableWidget::itemSelectionChanged,
        this, &HubManageDialog::updateButtonStates);
    connect(m_groupTable, &QTableWidget::itemDoubleClicked, this, &HubManageDialog::onEditGroup);
    groupLayout->addWidget(m_groupTable);

    addMultiRowTab(0, groupTab, tr("Groups"));

    // --- Tab 3: Active Sessions ---
    auto *sessionTab = new QWidget();
    auto *sessionLayout = new QVBoxLayout(sessionTab);

    auto *sessionBtnRow = new QHBoxLayout();
    m_disconnectSessionBtn = new QPushButton(tr("Disconnect Session"));
    m_sessionDetailBtn = new QPushButton(tr("Session Details"), sessionTab);
    m_sessionDetailBtn->setEnabled(false);
    connect(m_disconnectSessionBtn, &QPushButton::clicked,
        this, &HubManageDialog::onDisconnectSession);
    connect(m_sessionDetailBtn, &QPushButton::clicked, this, &HubManageDialog::onShowSessionStatus);
    sessionBtnRow->addWidget(m_disconnectSessionBtn);
    sessionBtnRow->addWidget(m_sessionDetailBtn);
    sessionBtnRow->addStretch();
    sessionLayout->addLayout(sessionBtnRow);

    m_sessionTable = new QTableWidget(0, 6);
    m_sessionTable->setHorizontalHeaderLabels({tr("Session Name"), tr("User Name"), tr("Client Host"), tr("Client IP"), tr("TCP Connections"), tr("Transfer Bytes")});
    m_sessionTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_sessionTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_sessionTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_sessionTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_sessionTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    m_sessionTable->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    m_sessionTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_sessionTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_sessionTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    connect(m_sessionTable, &QTableWidget::itemSelectionChanged,
        this, &HubManageDialog::updateButtonStates);
    connect(m_sessionTable, &QTableWidget::itemDoubleClicked,
        this, &HubManageDialog::onShowSessionStatus);
    sessionLayout->addWidget(m_sessionTable);

    addMultiRowTab(0, sessionTab, tr("Sessions"));

    // --- Tab 4: MAC Table ---
    {
        auto *macTab = new QWidget(this);
        auto *macLayout = new QVBoxLayout(macTab);

        m_macTable = new QTableWidget(0, 5, macTab);
        m_macTable->setHorizontalHeaderLabels({tr("Session Name"),
                                               tr("MAC Address"),
                                               tr("VLAN ID"),
                                               tr("Created Time"),
                                               tr("Updated Time")});
        m_macTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_macTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
        m_macTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_macTable->horizontalHeader()->setStretchLastSection(true);
        macLayout->addWidget(m_macTable);

        auto *btnLayout = new QHBoxLayout();
        m_deleteMacBtn = new QPushButton(tr("Delete Selected"), macTab);
        m_deleteMacBtn->setEnabled(false);
        btnLayout->addWidget(m_deleteMacBtn);
        btnLayout->addStretch();
        macLayout->addLayout(btnLayout);

        connect(m_macTable, &QTableWidget::itemSelectionChanged,
            this, &HubManageDialog::updateButtonStates);
        connect(m_deleteMacBtn, &QPushButton::clicked, this, &HubManageDialog::onDeleteMacTable);

        addMultiRowTab(0, macTab, tr("MAC Table"));
    }

    // --- Tab 5: IP Table ---
    {
        auto *ipTab = new QWidget(this);
        auto *ipLayout = new QVBoxLayout(ipTab);

        m_ipTable = new QTableWidget(0, 5, ipTab);
        m_ipTable->setHorizontalHeaderLabels({tr("Session Name"),
                                              tr("IP Address"),
                                              tr("DHCP"),
                                              tr("Created Time"),
                                              tr("Updated Time")});
        m_ipTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_ipTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
        m_ipTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_ipTable->horizontalHeader()->setStretchLastSection(true);
        ipLayout->addWidget(m_ipTable);

        auto *btnLayout = new QHBoxLayout();
        m_deleteIpBtn = new QPushButton(tr("Delete Selected"), ipTab);
        m_deleteIpBtn->setEnabled(false);
        btnLayout->addWidget(m_deleteIpBtn);
        btnLayout->addStretch();
        ipLayout->addLayout(btnLayout);

        connect(m_ipTable, &QTableWidget::itemSelectionChanged,
            this, &HubManageDialog::updateButtonStates);
        connect(m_deleteIpBtn, &QPushButton::clicked, this, &HubManageDialog::onDeleteIpTable);

        addMultiRowTab(0, ipTab, tr("IP Table"));
    }
    // --- Tab 6: Auth Settings (RADIUS & Trusted Root CA) ---
    auto *authTab = new QWidget();
    auto *authLayout = new QVBoxLayout(authTab);

    auto *radiusBox = new QGroupBox(tr("RADIUS Authentication Server"));
    auto *radiusLayout = new QVBoxLayout(radiusBox);
    m_useRadiusCheck = new QCheckBox(tr("Use External RADIUS Server for RADIUS-authenticated Users"));
    radiusLayout->addWidget(m_useRadiusCheck);

    auto *radiusForm = new QFormLayout();
    m_radiusHostEdit = new QLineEdit();
    m_radiusHostEdit->setPlaceholderText(QStringLiteral("radius.example.com, 192.168.1.10"));
    auto *radiusHint = new QLabel(tr("Separate multiple hosts with commas (,) or semicolons (;). "
                                     "All servers share the UDP port, secret and retry interval."));
    radiusHint->setWordWrap(true);
    m_radiusHostEdit->setAccessibleDescription(radiusHint->text());
    m_radiusPortSpin = new QSpinBox();
    m_radiusPortSpin->setRange(1, 65535);
    m_radiusPortSpin->setValue(1812);
    m_radiusSecretEdit = new PasswordEdit();
    m_radiusSecretEdit->setPlaceholderText(tr("RADIUS Shared Secret"));
    m_radiusRetrySpin = new QSpinBox();
    m_radiusRetrySpin->setRange(100, 10000);
    m_radiusRetrySpin->setSingleStep(100);
    m_radiusRetrySpin->setValue(500);
    m_radiusRetrySpin->setSuffix(tr(" ms"));

    radiusForm->addRow(tr("RADIUS Server Host:"), m_radiusHostEdit);
    radiusForm->addRow(QString(), radiusHint);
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

    connect(m_useRadiusCheck, &QCheckBox::toggled, this,
        [this](bool checked)
        {
            m_radiusHostEdit->setEnabled(checked);
            m_radiusPortSpin->setEnabled(checked);
            m_radiusSecretEdit->setEnabled(checked);
            m_radiusRetrySpin->setEnabled(checked);
        });
    if (caps.radiusUnavailable)
    {
        radiusLayout->addWidget(new QLabel(tr("RADIUS authentication is unavailable on this server.")));
        radiusBox->setEnabled(false);
    }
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
    auto *crlButton = new QPushButton(tr("Certificate Revocation List (CRL)..."));
    caBtnRow->addWidget(crlButton);
    connect(crlButton, &QPushButton::clicked, this, [this] {
        CrlDialog dialog(m_client, m_profile, m_hubName, this);
        dialog.exec();
    });
    caLayout->addLayout(caBtnRow);

    m_caTable = new QTableWidget(0, 3);
    m_caTable->setHorizontalHeaderLabels({tr("Subject"), tr("Issuer"), tr("Expires")});
    m_caTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_caTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_caTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_caTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_caTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_caTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    connect(m_caTable, &QTableWidget::itemSelectionChanged,
        this, &HubManageDialog::updateButtonStates);
    caLayout->addWidget(m_caTable);
    auto *caUnavailable = new QLabel(tr("CA management is unavailable on this server."));
    caUnavailable->hide();
    caLayout->addWidget(caUnavailable);

    authLayout->addWidget(caBox);
    addMultiRowTab(1, authTab, tr("Auth Settings"));

    // --- Tab 7: SecureNAT (Virtual NAT & DHCP Server) ---
    auto *snatScroll = new QScrollArea();
    snatScroll->setWidgetResizable(true);
    auto *snatTab = new QWidget();
    auto *snatLayout = new QVBoxLayout(snatTab);

    // --- Tab 8: Log Settings ---
    auto *logTab = new QWidget(this);
    auto *logLayout = new QVBoxLayout(logTab);

    auto *secGroup = new QGroupBox(tr("Security Log"), this);
    auto *secForm = new QFormLayout(secGroup);
    m_saveSecLogCheck = new QCheckBox(tr("Save Security Log"), this);
    m_secLogSwitchCombo = new QComboBox(this);
    const QList<QPair<QString, int>> switchTypes = {
        {tr("No rotation"), 0},
        {tr("Every second"), 1},
        {tr("Every minute"), 2},
        {tr("Every hour"), 3},
        {tr("Every day"), 4},
        {tr("Every month"), 5}};
    for (const auto &st : switchTypes)
        m_secLogSwitchCombo->addItem(st.first, st.second);
    secForm->addRow(QString(), m_saveSecLogCheck);
    secForm->addRow(tr("Log File Rotation:"), m_secLogSwitchCombo);
    logLayout->addWidget(secGroup);

    auto *pktGroup = new QGroupBox(tr("Packet Log"), this);
    auto *pktForm = new QFormLayout(pktGroup);
    m_savePktLogCheck = new QCheckBox(tr("Save Packet Log"), this);
    m_pktLogSwitchCombo = new QComboBox(this);
    for (const auto &st : switchTypes)
        m_pktLogSwitchCombo->addItem(st.first, st.second);
    pktForm->addRow(QString(), m_savePktLogCheck);
    pktForm->addRow(tr("Log File Rotation:"), m_pktLogSwitchCombo);

    const QStringList pktLabels = {
        tr("TCP Connection"), tr("TCP Data"), tr("DHCP"), tr("UDP"),
        tr("ICMP"), tr("IP"), tr("ARP"), tr("Ethernet")};
    for (int i = 0; i < 8; ++i)
    {
        m_pktLogItemCombos[i] = new QComboBox(this);
        m_pktLogItemCombos[i]->addItem(tr("None"), 0);
        m_pktLogItemCombos[i]->addItem(tr("Header only"), 1);
        m_pktLogItemCombos[i]->addItem(tr("Full packet"), 2);
        if (caps.enterpriseRestricted)
            disableChoice(m_pktLogItemCombos[i], 2, tr("This server omits packet details and payloads."));
        pktForm->addRow(pktLabels.at(i) + QStringLiteral(":"), m_pktLogItemCombos[i]);
    }
    if (caps.enterpriseRestricted)
    {
        const auto reason = tr("This server omits packet details and payloads.");
        pktGroup->setToolTip(reason);
        pktForm->addRow(new QLabel(reason));
    }
    logLayout->addWidget(pktGroup);

    m_saveHubLogBtn = new QPushButton(tr("Save Log Settings"), this);
    m_saveHubLogBtn->setEnabled(false);
    logLayout->addWidget(m_saveHubLogBtn, 0, Qt::AlignRight);
    logLayout->addStretch();
    addMultiRowTab(1, logTab, tr("Log Settings"));

    // Enable / Disable action bar
    auto *snatTopBox = new QGroupBox(tr("SecureNAT Function Control"));
    auto *snatTopLayout = new QHBoxLayout(snatTopBox);
    m_snatStateLabel = new QLabel(tr("Status: Checking..."));
    m_enableSnatBtn = new QPushButton(tr("Enable SecureNAT"));
    m_disableSnatBtn = new QPushButton(tr("Disable SecureNAT"));
    m_snatTablesBtn = new QPushButton(tr("NAT && DHCP Tables..."), snatTab);
    auto *saveSnatBtn = new QPushButton(tr("Save SecureNAT Settings"));
    connect(m_snatTablesBtn, &QPushButton::clicked, this, &HubManageDialog::onShowSecureNatTables);
    connect(m_enableSnatBtn, &QPushButton::clicked, this, &HubManageDialog::onEnableSecureNat);
    connect(m_disableSnatBtn, &QPushButton::clicked, this, &HubManageDialog::onDisableSecureNat);
    connect(saveSnatBtn, &QPushButton::clicked, this, &HubManageDialog::onSaveSecureNatOption);

    snatTopLayout->addWidget(m_snatStateLabel);
    snatTopLayout->addSpacing(12);
    snatTopLayout->addWidget(m_enableSnatBtn);
    snatTopLayout->addWidget(m_disableSnatBtn);
    snatTopLayout->addWidget(m_snatTablesBtn);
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
    if (caps.pushRoutesUnavailable)
    {
        m_snatDhcpRoutesEdit->setEnabled(false);
        m_snatDhcpRoutesEdit->setToolTip(tr("DHCP route distribution is unavailable on this server."));
    }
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
    if (caps.pushRoutesUnavailable)
        dhcpForm->addRow(new QLabel(m_snatDhcpRoutesEdit->toolTip()));
    dhcpLayout->addLayout(dhcpForm);
    snatLayout->addWidget(dhcpBox);

    snatScroll->setWidget(snatTab);
    addMultiRowTab(1, snatScroll, tr("SecureNAT"));

    // --- Tab 9: Virtual HUB Properties ---
    auto *propTab = new QWidget();
    auto *propLayout = new QVBoxLayout(propTab);

    auto *propBox = new QGroupBox(tr("Virtual HUB Basic Properties"));
    auto *propForm = new QFormLayout(propBox);

    m_maxSessionSpin = new QSpinBox();
    m_maxSessionSpin->setRange(0, 1000000);
    m_maxSessionSpin->setSpecialValueText(tr("0 (Unlimited)"));
    m_maxSessionSpin->setValue(0);

    m_noEnumCheck = new QCheckBox(tr("Do not enumerate this Virtual HUB to anonymous users (NoEnum)"));

    propForm->addRow(tr("Max Concurrent Sessions:"), m_maxSessionSpin);
    propForm->addRow(QString(), m_noEnumCheck);
    propLayout->addWidget(propBox);

    auto *hubPassBox = new QGroupBox(tr("Virtual HUB Administrator Password"));
    auto *hubPassLayout = new QVBoxLayout(hubPassBox);
    m_changeHubPassCheck = new QCheckBox(tr("Change Virtual HUB Administrator Password"));
    hubPassLayout->addWidget(m_changeHubPassCheck);

    auto *hubPassForm = new QFormLayout();
    m_hubPassEdit = new PasswordEdit();
    m_hubPassEdit->setEnabled(false);
    m_hubPassConfirmEdit = new PasswordEdit();
    m_hubPassConfirmEdit->setEnabled(false);

    hubPassForm->addRow(tr("New Password:"), m_hubPassEdit);
    hubPassForm->addRow(tr("Confirm Password:"), m_hubPassConfirmEdit);
    hubPassLayout->addLayout(hubPassForm);
    propLayout->addWidget(hubPassBox);

    connect(m_changeHubPassCheck, &QCheckBox::toggled, this,
        [this](bool checked)
        {
            m_hubPassEdit->setEnabled(checked);
            m_hubPassConfirmEdit->setEnabled(checked);
            if (!checked)
            {
                m_hubPassEdit->clear();
                m_hubPassConfirmEdit->clear();
            }
        });

    auto *propSaveRow = new QHBoxLayout();
    propSaveRow->addStretch();
    m_saveHubPropsBtn = new QPushButton(tr("Save HUB Properties"));
    connect(m_saveHubPropsBtn, &QPushButton::clicked, this, &HubManageDialog::onSaveHubProperties);
    propSaveRow->addWidget(m_saveHubPropsBtn);
    propLayout->addLayout(propSaveRow);
    auto *extOptBox = new QGroupBox(tr("Advanced Virtual HUB Options"));
    auto *extOptLayout = new QHBoxLayout(extOptBox);
    auto *hubExtOptBtn = new QPushButton(tr("HUB Extended Options..."));
    auto *hubAdminOptBtn = new QPushButton(tr("HUB Admin Options..."));
    auto *hubMsgBtn = new QPushButton(tr("Login Message..."));
    extOptLayout->addWidget(hubMsgBtn);
    hubExtOptBtn->setToolTip(tr("Configure internal Virtual HUB behavior parameters (GetHubExtOptions / SetHubExtOptions)."));
    hubAdminOptBtn->setToolTip(tr("Configure permissions and limits when logged in as Virtual HUB Administrator (GetHubAdminOptions / SetHubAdminOptions)."));
    hubMsgBtn->setToolTip(tr("Configure welcome or warning message displayed to VPN clients upon connection (GetHubMsg / SetHubMsg)."));
    connect(hubExtOptBtn, &QPushButton::clicked, this, &HubManageDialog::onEditHubExtOptions);
    connect(hubAdminOptBtn, &QPushButton::clicked, this, &HubManageDialog::onEditHubAdminOptions);
    connect(hubMsgBtn, &QPushButton::clicked, this, &HubManageDialog::onEditHubMsg);
    extOptLayout->addWidget(hubExtOptBtn);
    extOptLayout->addWidget(hubAdminOptBtn);
    extOptLayout->addStretch();
    propLayout->addWidget(extOptBox);
    propLayout->addStretch();

    addMultiRowTab(1, propTab, tr("Properties"));

    // --- Tab 10: Source IP Access Control List (ACList) ---
    auto *acTab = new QWidget();
    auto *acLayout = new QVBoxLayout(acTab);

    auto *acHelpLabel = new QLabel(
        tr("Restrict client connections by source IP address or subnet before authentication. "
           "Rules are evaluated in priority order (top to bottom). If no rules exist, all source IPs are allowed."));
    acHelpLabel->setWordWrap(true);
    acLayout->addWidget(acHelpLabel);

    auto *acBtnRow = new QHBoxLayout();
    m_addAcBtn = new QPushButton(tr("Add Rule..."));
    m_editAcBtn = new QPushButton(tr("Edit Rule..."));
    m_deleteAcBtn = new QPushButton(tr("Delete Rule"));
    m_moveUpAcBtn = new QPushButton(tr("Move Up"));
    m_moveDownAcBtn = new QPushButton(tr("Move Down"));
    m_saveAcBtn = new QPushButton(tr("Save ACL Changes"));

    connect(m_addAcBtn, &QPushButton::clicked, this, &HubManageDialog::onAddAcItem);
    connect(m_editAcBtn, &QPushButton::clicked, this, &HubManageDialog::onEditAcItem);
    connect(m_deleteAcBtn, &QPushButton::clicked, this, &HubManageDialog::onDeleteAcItem);
    connect(m_moveUpAcBtn, &QPushButton::clicked, this, &HubManageDialog::onMoveAcItemUp);
    connect(m_moveDownAcBtn, &QPushButton::clicked, this, &HubManageDialog::onMoveAcItemDown);
    connect(m_saveAcBtn, &QPushButton::clicked, this, &HubManageDialog::onSaveAcList);

    acBtnRow->addWidget(m_addAcBtn);
    acBtnRow->addWidget(m_editAcBtn);
    acBtnRow->addWidget(m_deleteAcBtn);
    acBtnRow->addSpacing(8);
    acBtnRow->addWidget(m_moveUpAcBtn);
    acBtnRow->addWidget(m_moveDownAcBtn);
    acBtnRow->addStretch();
    acBtnRow->addWidget(m_saveAcBtn);
    acLayout->addLayout(acBtnRow);

    m_acTable = new QTableWidget(0, 4);
    m_acTable->setHorizontalHeaderLabels({tr("Priority"), tr("Action"), tr("Source IP Address"), tr("Subnet Mask")});
    m_acTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_acTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_acTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_acTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    m_acTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_acTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_acTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    connect(m_acTable, &QTableWidget::itemSelectionChanged,
        this, &HubManageDialog::updateButtonStates);
    connect(m_acTable, &QTableWidget::itemDoubleClicked, this, &HubManageDialog::onEditAcItem);
    acLayout->addWidget(m_acTable);

    if (caps.sourceAclUnavailable)
    {
        acLayout->addWidget(new QLabel(tr("Source IP access control is unavailable on this server.")));
        acTab->setEnabled(false);
    }
    addMultiRowTab(1, acTab, tr("Source IP ACL"));

    // --- Tab 11: Packet Filtering (Access List) ---
    auto *pfTab = new QWidget();
    auto *pfLayout = new QVBoxLayout(pfTab);

    auto *pfBtnRow = new QHBoxLayout();
    m_addAccessBtn = new QPushButton(tr("Add Filter..."));
    m_editAccessBtn = new QPushButton(tr("Edit Filter..."));
    m_deleteAccessBtn = new QPushButton(tr("Delete Filter"));
    m_toggleAccessBtn = new QPushButton(tr("Enable / Disable"));
    m_moveUpAccessBtn = new QPushButton(tr("Move Up"));
    m_moveDownAccessBtn = new QPushButton(tr("Move Down"));
    m_saveAccessBtn = new QPushButton(tr("Save Access List"));

    connect(m_addAccessBtn, &QPushButton::clicked, this, &HubManageDialog::onAddAccessItem);
    connect(m_editAccessBtn, &QPushButton::clicked, this, &HubManageDialog::onEditAccessItem);
    connect(m_deleteAccessBtn, &QPushButton::clicked, this, &HubManageDialog::onDeleteAccessItem);
    connect(m_toggleAccessBtn, &QPushButton::clicked,
        this, &HubManageDialog::onToggleAccessItemActive);
    connect(m_moveUpAccessBtn, &QPushButton::clicked, this, &HubManageDialog::onMoveAccessItemUp);
    connect(m_moveDownAccessBtn, &QPushButton::clicked,
        this, &HubManageDialog::onMoveAccessItemDown);
    connect(m_saveAccessBtn, &QPushButton::clicked, this, &HubManageDialog::onSaveAccessList);

    pfBtnRow->addWidget(m_addAccessBtn);
    pfBtnRow->addWidget(m_editAccessBtn);
    pfBtnRow->addWidget(m_deleteAccessBtn);
    pfBtnRow->addWidget(m_toggleAccessBtn);
    pfBtnRow->addSpacing(6);
    pfBtnRow->addWidget(m_moveUpAccessBtn);
    pfBtnRow->addWidget(m_moveDownAccessBtn);
    pfBtnRow->addStretch();
    pfBtnRow->addWidget(m_saveAccessBtn);
    pfLayout->addLayout(pfBtnRow);

    m_accessTable = new QTableWidget(0, 7);
    m_accessTable->setHorizontalHeaderLabels({tr("Priority"), tr("Status"), tr("Action"), tr("Protocol / Ports"),
                                              tr("Source"), tr("Destination"), tr("Note")});
    m_accessTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_accessTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_accessTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_accessTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_accessTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    m_accessTable->horizontalHeader()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    m_accessTable->horizontalHeader()->setSectionResizeMode(6, QHeaderView::Stretch);
    m_accessTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_accessTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_accessTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    connect(m_accessTable, &QTableWidget::itemSelectionChanged,
        this, &HubManageDialog::updateButtonStates);
    connect(m_accessTable, &QTableWidget::itemDoubleClicked,
        this, &HubManageDialog::onEditAccessItem);
    pfLayout->addWidget(m_accessTable);

    addMultiRowTab(1, pfTab, tr("Access List"));

    // --- Tab 12: Cascade Connections (Links) ---
    auto *linkTab = new QWidget();
    auto *linkLayout = new QVBoxLayout(linkTab);

    auto *linkBtnRow = new QHBoxLayout();
    auto *createLinkBtn = new QPushButton(tr("New Cascade..."));
    m_editLinkBtn = new QPushButton(tr("Edit..."));
    m_deleteLinkBtn = new QPushButton(tr("Delete"));
    m_onlineLinkBtn = new QPushButton(tr("Online"));
    m_offlineLinkBtn = new QPushButton(tr("Offline"));
    m_statusLinkBtn = new QPushButton(tr("Status..."));

    connect(createLinkBtn, &QPushButton::clicked, this, &HubManageDialog::onCreateLink);
    connect(m_editLinkBtn, &QPushButton::clicked, this, &HubManageDialog::onEditLink);
    connect(m_deleteLinkBtn, &QPushButton::clicked, this, &HubManageDialog::onDeleteLink);
    connect(m_onlineLinkBtn, &QPushButton::clicked, this, &HubManageDialog::onSetLinkOnline);
    connect(m_offlineLinkBtn, &QPushButton::clicked, this, &HubManageDialog::onSetLinkOffline);
    connect(m_statusLinkBtn, &QPushButton::clicked, this, &HubManageDialog::onCheckLinkStatus);

    linkBtnRow->addWidget(createLinkBtn);
    linkBtnRow->addWidget(m_editLinkBtn);
    linkBtnRow->addWidget(m_deleteLinkBtn);
    linkBtnRow->addSpacing(6);
    linkBtnRow->addWidget(m_onlineLinkBtn);
    linkBtnRow->addWidget(m_offlineLinkBtn);
    linkBtnRow->addSpacing(6);
    linkBtnRow->addWidget(m_statusLinkBtn);
    linkBtnRow->addStretch();
    linkLayout->addLayout(linkBtnRow);

    m_linkTable = new QTableWidget(0, 5);
    m_linkTable->setHorizontalHeaderLabels({tr("Connection Name"), tr("Status"), tr("Destination Host"), tr("Destination HUB"), tr("Last Error")});
    m_linkTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_linkTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_linkTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_linkTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_linkTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    m_linkTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_linkTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_linkTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    connect(m_linkTable, &QTableWidget::itemSelectionChanged,
        this, &HubManageDialog::updateButtonStates);
    connect(m_linkTable, &QTableWidget::itemDoubleClicked, this, &HubManageDialog::onEditLink);
    linkLayout->addWidget(m_linkTable);

    addMultiRowTab(0, linkTab, tr("Cascade Connections"));

    // Select first tab (Users) by default
    if (auto *firstBtn = tabBtnGroup->button(0))
        firstBtn->setChecked(true);
    pageStack->setCurrentIndex(0);

    tabContainerLayout->addWidget(tabGridWidget);
    tabContainerLayout->addWidget(pageStack, 1);
    mainLayout->addWidget(tabContainer, 1);

    // Bottom status & close
    auto *bottomRow = new QHBoxLayout();
    m_statusLabel = new DialogStatus(this);
    m_statusLabel->follow(pageStack);
    bottomRow->addWidget(m_statusLabel, 1);
    auto *closeBtn = new QPushButton(tr("Close"));
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    bottomRow->addWidget(closeBtn);
    mainLayout->addLayout(bottomRow);

    // RPC signal connections
    connect(m_client, &SoftEtherRpcClient::enumUserReceived, this,
        [this](const QString &profileId, const QString &hub, const QList<UserSummary> &users)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;
            m_statusLabel->loaded("EnumUser");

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
        });

    connect(m_client, &SoftEtherRpcClient::enumGroupReceived, this,
        [this](const QString &profileId, const QString &hub, const QList<GroupSummary> &groups)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;
            m_statusLabel->loaded("EnumGroup");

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
                m_groupTable->setItem(row, 4, new QTableWidgetItem(
                    g.hasTransferStats ? loc.formattedDataSize(static_cast<qint64>(g.totalBytes()))
                                       : QStringLiteral("-")));
            }
            updateButtonStates();
        });

    connect(m_client, &SoftEtherRpcClient::enumSessionReceived, this,
        [this](const QString &profileId, const QString &hub, const QList<SessionSummary> &sessions)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;
            m_statusLabel->loaded("EnumSession");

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

    auto userChanged = [this](const QString &profileId, const QString &hub, const QString &message)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        m_statusLabel->showMessage(message, m_userTable);
        refreshAll();
    };
    connect(m_client, &SoftEtherRpcClient::hubSubOperationSucceeded, this, userChanged);
    connect(m_client, &SoftEtherRpcClient::userOperationSucceeded, this, userChanged);
    connect(m_client, &SoftEtherRpcClient::sessionDeleted, this,
        [this](const QString &id, const QString &hub, const QString &name) {
            if (id != m_profile.id || hub != m_hubName)
                return;
            m_statusLabel->showMessage(tr("Session %1 disconnected.").arg(name), m_sessionTable);
            m_client->fetchEnumSession(m_profile, m_hubName);
        });

    connect(m_client, &SoftEtherRpcClient::groupOperationSucceeded, this,
        [this](const QString &profileId, const QString &hub, const QString &message)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;

            m_statusLabel->showMessage(message, m_groupTable);
            refreshAll();
        });

    connect(m_client, &SoftEtherRpcClient::hubRadiusReceived, this,
        [this](const QString &profileId, const QString &hub, const HubRadiusConfig &cfg)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;
            m_statusLabel->loaded("GetHubRadius");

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

    connect(m_client, &SoftEtherRpcClient::hubRadiusSaved, this,
        [this](const QString &profileId, const QString &hub)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;

            m_statusLabel->showMessage(tr("RADIUS settings saved."), m_saveRadiusBtn);
            m_client->fetchHubRadius(m_profile, m_hubName);
        });

    connect(m_client, &SoftEtherRpcClient::enumHubCaReceived, this,
        [this, caUnavailable](const QString &profileId, const QString &hub, const QList<HubCaSummary> &caList)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;
            m_statusLabel->loaded("EnumCa");
            caUnavailable->hide();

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

    connect(m_client, &SoftEtherRpcClient::hubCaOperationSucceeded, this,
        [this](const QString &profileId, const QString &hub, const QString &message)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;

            m_statusLabel->showMessage(message, m_caTable);
            m_client->fetchEnumHubCa(m_profile, m_hubName);
        });

    connect(m_client, &SoftEtherRpcClient::hubCaNotSupported, this,
        [this, caUnavailable](const QString &profileId, const QString &hub)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;
            m_statusLabel->loaded("EnumCa");
            caUnavailable->show();

            m_caList.clear();
            m_caTable->setRowCount(0);
            m_caTable->setEnabled(false);
            m_addCaBtn->setEnabled(false);
            m_deleteCaBtn->setEnabled(false);
        });

    connect(m_client, &SoftEtherRpcClient::secureNatOptionReceived, this,
        [this, snatScroll](const QString &profileId, const QString &hub, const SecureNatOption &opt)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;
            m_statusLabel->loaded("GetSecureNATOption");

            snatScroll->setEnabled(true);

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

    connect(m_client, &SoftEtherRpcClient::secureNatNotSupported, this,
        [this, snatTab](const QString &profileId, const QString &hub, const QString &method)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;

            m_statusLabel->loaded(method);
            snatTab->setEnabled(false);
            m_snatStateLabel->setText(tr("SecureNAT is unavailable on this server."));
        });

    connect(m_client, &SoftEtherRpcClient::secureNatOperationSucceeded, this,
        [this](const QString &profileId, const QString &hub, const QString &message)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;

            m_statusLabel->showMessage(message, m_snatStateLabel);
            m_client->fetchSecureNatOption(m_profile, m_hubName);
            m_client->fetchSecureNatStatus(m_profile, m_hubName);
        });

    connect(m_client, &SoftEtherRpcClient::secureNatStatusChanged, this,
        [this](const QString &profileId, const QString &hub, bool enabled, const QString &modeSummary)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;
            m_statusLabel->loaded("GetSecureNatStatus");
            if (!m_snatStateLabel->isEnabled())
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

    connect(m_client, &SoftEtherRpcClient::hubPropertiesReceived, this,
        [this](const QString &profileId, const QString &hub, const HubProperties &props)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;
            m_statusLabel->loaded("GetHub");

            m_hubProps = props;
            m_maxSessionSpin->setValue(static_cast<int>(props.maxSession));
            m_noEnumCheck->setChecked(props.noEnum);
            m_changeHubPassCheck->setChecked(false);
            m_hubPassEdit->clear();
            m_hubPassConfirmEdit->clear();
        });

    connect(m_client, &SoftEtherRpcClient::hubPropertiesSaved, this,
        [this](const QString &profileId, const QString &hub)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;

            m_statusLabel->showMessage(tr("Virtual HUB properties saved."), m_saveHubPropsBtn);
            m_client->fetchHub(m_profile, m_hubName);
        });

    connect(m_client, &SoftEtherRpcClient::acListReceived, this,
        [this](const QString &profileId, const QString &hub, const QList<AcListItem> &items)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;
            m_statusLabel->loaded("GetAcList");

            m_acList = items;
            rebuildAcTable();
            updateButtonStates();
        });

    connect(m_client, &SoftEtherRpcClient::acListSaved, this,
        [this](const QString &profileId, const QString &hub)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;

            m_statusLabel->showMessage(tr("Source IP access control list saved."), m_acTable);
            m_client->fetchAcList(m_profile, m_hubName);
        });

    connect(m_client, &SoftEtherRpcClient::enumAccessReceived, this,
        [this](const QString &profileId, const QString &hub, const QList<AccessListItem> &items)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;
            m_statusLabel->loaded("EnumAccess");

            m_accessList = items;
            rebuildAccessTable();
            updateButtonStates();
        });

    connect(m_client, &SoftEtherRpcClient::accessListSaved, this,
        [this](const QString &profileId, const QString &hub)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;

            m_statusLabel->showMessage(tr("Packet filter access list saved."), m_accessTable);
            m_client->fetchEnumAccess(m_profile, m_hubName);
        });

    connect(m_client, &SoftEtherRpcClient::enumLinkReceived, this,
        [this](const QString &profileId, const QString &hub, const QList<LinkSummary> &links)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;
            m_statusLabel->loaded("EnumLink");

            m_links = links;
            m_linkTable->setRowCount(links.size());
            for (int row = 0; row < links.size(); ++row)
            {
                const auto &l = links[row];
                QString statusStr;
                if (!l.online)
                    statusStr = tr("Offline");
                else if (l.connected)
                    statusStr = tr("Online (Connected)");
                else
                    statusStr = tr("Online (Connecting...)");

                m_linkTable->setItem(row, 0, new QTableWidgetItem(l.accountName));
                m_linkTable->setItem(row, 1, new QTableWidgetItem(statusStr));
                m_linkTable->setItem(row, 2, new QTableWidgetItem(l.hostname));
                m_linkTable->setItem(row, 3, new QTableWidgetItem(l.targetHubName));
                m_linkTable->setItem(row, 4, new QTableWidgetItem(l.lastError == 0 ? tr("None") : QString::number(l.lastError)));
            }
            updateButtonStates();
        });

    connect(m_client, &SoftEtherRpcClient::linkDetailReceived, this,
        [this](const QString &profileId, const QString &hub, const LinkDetail &detail)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;

            m_statusLabel->finishProgress(tr("Loading cascade connection settings..."));
            openLinkEditor(true, detail);
        });

    connect(m_client, &SoftEtherRpcClient::linkStatusReceived, this,
        [this](const QString &profileId, const QString &hub, const QString &accountName, const QString &statusSummary)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;

            QMessageBox::information(this, tr("Cascade Status - %1").arg(accountName), statusSummary);
        });

    connect(m_client, &SoftEtherRpcClient::linkOperationSucceeded, this,
        [this](const QString &profileId, const QString &hub, const QString &message)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;

            m_statusLabel->showMessage(message, m_linkTable);
            m_client->fetchEnumLink(m_profile, m_hubName);
        });

    connect(m_client, &SoftEtherRpcClient::userDetailReceived, this,
        [this](const QString &profileId, const UserDetail &user)
        {
            if (profileId != m_profile.id || user.hubName != m_hubName)
                return;

            m_statusLabel->finishProgress(tr("Loading user details..."));
            openUserEditor(true, user);
        });

    connect(m_client, &SoftEtherRpcClient::groupDetailReceived, this,
        [this](const QString &profileId, const GroupDetail &group)
        {
            if (profileId != m_profile.id || group.hubName != m_hubName)
                return;

            m_statusLabel->finishProgress(tr("Loading group details..."));
            openGroupEditor(true, group);
        });

    connect(m_saveHubLogBtn, &QPushButton::clicked, this, &HubManageDialog::onSaveHubLog);

    connect(m_client, &SoftEtherRpcClient::hubLogReceived, this,
        [this](const QString &pid, const QString &hub, const HubLogConfig &cfg)
        {
            if (pid != m_profile.id || hub != m_hubName)
                return;
            m_statusLabel->loaded("GetHubLog");
            m_saveHubLogBtn->setEnabled(true);
            m_saveSecLogCheck->setChecked(cfg.saveSecurityLog);
            int sIdx = m_secLogSwitchCombo->findData(static_cast<int>(cfg.securityLogSwitchType));
            if (sIdx >= 0)
                m_secLogSwitchCombo->setCurrentIndex(sIdx);

            m_savePktLogCheck->setChecked(cfg.savePacketLog);
            int pIdx = m_pktLogSwitchCombo->findData(static_cast<int>(cfg.packetLogSwitchType));
            if (pIdx >= 0)
                m_pktLogSwitchCombo->setCurrentIndex(pIdx);

            for (int i = 0; i < 8; ++i)
            {
                int cIdx = m_pktLogItemCombos[i]->findData(static_cast<int>(cfg.packetLogConfig[i]));
                if (cIdx >= 0)
                    m_pktLogItemCombos[i]->setCurrentIndex(cIdx);
            }
        });

    connect(m_client, &SoftEtherRpcClient::hubLogSaved, this,
        [this](const QString &pid, const QString &hub)
        {
            if (pid != m_profile.id || hub != m_hubName)
                return;
            m_statusLabel->showMessage(tr("Virtual HUB log settings saved."), m_saveHubLogBtn);
        });

    connect(m_client, &SoftEtherRpcClient::enumMacTableReceived, this,
        [this](const QString &profileId, const QString &hubName, const QList<MacTableEntry> &entries)
        {
            if (profileId != m_profile.id || hubName != m_hubName)
                return;
            m_statusLabel->loaded("EnumMacTable");
            m_macEntries = entries;
            m_macTable->setRowCount(entries.size());
            for (int row = 0; row < entries.size(); ++row)
            {
                const auto &e = entries.at(row);
                m_macTable->setItem(row, 0, new QTableWidgetItem(e.sessionName));
                m_macTable->setItem(row, 1, new QTableWidgetItem(e.macAddress));
                m_macTable->setItem(row, 2, new QTableWidgetItem(e.vlanId == 0 ? QStringLiteral("-") : QString::number(e.vlanId)));
                m_macTable->setItem(row, 3, new QTableWidgetItem(e.createdTime));
                m_macTable->setItem(row, 4, new QTableWidgetItem(e.updatedTime));
            }
            m_macTable->resizeColumnsToContents();
            updateButtonStates();
        });

    connect(m_client, &SoftEtherRpcClient::macTableDeleted, this,
        [this](const QString &profileId, const QString &hubName, quint32)
        {
            if (profileId != m_profile.id || hubName != m_hubName)
                return;
            m_statusLabel->showMessage(tr("MAC table entry deleted."), m_macTable);
            m_client->fetchEnumMacTable(m_profile, m_hubName);
        });

    connect(m_client, &SoftEtherRpcClient::enumIpTableReceived, this,
        [this](const QString &profileId, const QString &hubName, const QList<IpTableEntry> &entries)
        {
            if (profileId != m_profile.id || hubName != m_hubName)
                return;
            m_statusLabel->loaded("EnumIpTable");
            m_ipEntries = entries;
            m_ipTable->setRowCount(entries.size());
            for (int row = 0; row < entries.size(); ++row)
            {
                const auto &e = entries.at(row);
                m_ipTable->setItem(row, 0, new QTableWidgetItem(e.sessionName));
                m_ipTable->setItem(row, 1, new QTableWidgetItem(e.ipAddress));
                m_ipTable->setItem(row, 2, new QTableWidgetItem(e.dhcpAllocated ? tr("Yes") : tr("No")));
                m_ipTable->setItem(row, 3, new QTableWidgetItem(e.createdTime));
                m_ipTable->setItem(row, 4, new QTableWidgetItem(e.updatedTime));
            }
            m_ipTable->resizeColumnsToContents();
            updateButtonStates();
        });

    connect(m_client, &SoftEtherRpcClient::ipTableDeleted, this,
        [this](const QString &profileId, const QString &hubName, quint32)
        {
            if (profileId != m_profile.id || hubName != m_hubName)
                return;
            m_statusLabel->showMessage(tr("IP table entry deleted."), m_ipTable);
            m_client->fetchEnumIpTable(m_profile, m_hubName);
        });

    connect(m_client, &SoftEtherRpcClient::sessionStatusReceived,
        this, &HubManageDialog::showSessionStatus);

    connect(m_client, &SoftEtherRpcClient::hubStatusReceived,
        this, &HubManageDialog::showHubStatus);

    // refreshAll() sends requests for every page concurrently.
    QHash<QString, QWidget *> errorPages;
    auto registerPage = [&errorPages](QWidget *control, const QStringList &methods) {
        for (const auto &method : methods)
            errorPages.insert(method, control);
    };
    registerPage(m_userTable, {"EnumUser", "GetUser", "CreateUser", "SetUser", "DeleteUser"});
    registerPage(m_groupTable, {"EnumGroup", "GetGroup", "CreateGroup", "SetGroup", "DeleteGroup"});
    registerPage(m_sessionTable, {"EnumSession", "GetSessionStatus", "DeleteSession"});
    registerPage(m_macTable, {"EnumMacTable", "DeleteMacTable"});
    registerPage(m_ipTable, {"EnumIpTable", "DeleteIpTable"});
    registerPage(m_caTable, {"GetHubRadius", "SetHubRadius", "EnumCa", "AddCa", "DeleteCa"});
    registerPage(m_saveHubLogBtn, {"GetHubLog", "SetHubLog"});
    registerPage(m_snatStateLabel, {"GetSecureNATOption", "SetSecureNATOption", "GetSecureNatStatus",
                                    "EnableSecureNat", "DisableSecureNat"});
    registerPage(m_saveHubPropsBtn, {"GetHub", "SetHub", "GetHubExtOptions", "SetHubExtOptions",
                                     "GetHubAdminOptions", "SetHubAdminOptions", "GetHubMsg", "SetHubMsg"});
    registerPage(m_acTable, {"GetAcList", "SetAcList"});
    registerPage(m_accessTable, {"EnumAccess", "SetAccessList"});
    registerPage(m_linkTable, {"EnumLink", "GetLink", "CreateLink", "SetLink", "DeleteLink",
                               "SetLinkOnline", "SetLinkOffline", "GetLinkStatus"});
    connect(m_client, &SoftEtherRpcClient::rpcError, this, [this, errorPages](const RpcFailure &failure) {
        if (failure.profileId != m_profile.id || failure.hub != m_hubName)
            return;
        // GetHubStatus is the first step of fetchSecureNatStatus().
        m_statusLabel->loaded(failure.method == "GetHubStatus" ? "GetSecureNatStatus" : failure.method, false);
        if (failure.method == "GetHubStatus" || errorPages.contains(failure.method))
            m_statusLabel->showMessage(rpcFailureSummary(failure), errorPages.value(failure.method));
        if (failure.method == "GetHubStatus" || failure.method == "GetSecureNatStatus")
        {
            m_snatStateLabel->setText(tr("Status unknown. Refresh to try again."));
            m_enableSnatBtn->setEnabled(false);
            m_disableSnatBtn->setEnabled(false);
        }
    });
    updateButtonStates();
    auto loadHub = [this, refreshBtn, snatTab](bool manual) {
        snatTab->setEnabled(true);
        m_statusLabel->beginLoad({"EnumUser", "EnumGroup", "EnumSession", "GetHubRadius", "EnumCa",
                                  "GetSecureNATOption", "GetSecureNatStatus", "GetHub", "GetAcList",
                                  "EnumAccess", "EnumLink", "GetHubLog", "EnumMacTable", "EnumIpTable"},
                                 manual, refreshBtn);
        refreshAll();
    };
    connect(refreshBtn, &QPushButton::clicked, this, [loadHub] { loadHub(true); });
    loadHub(false);
}

// --- Common State & Refresh Slots ---

void HubManageDialog::refreshAll()
{
    m_client->fetchEnumUser(m_profile, m_hubName);
    m_client->fetchEnumGroup(m_profile, m_hubName);
    m_client->fetchEnumSession(m_profile, m_hubName);
    m_client->fetchHubRadius(m_profile, m_hubName);
    m_client->fetchEnumHubCa(m_profile, m_hubName);
    m_client->fetchSecureNatOption(m_profile, m_hubName);
    m_client->fetchSecureNatStatus(m_profile, m_hubName);
    m_client->fetchHub(m_profile, m_hubName);
    m_client->fetchAcList(m_profile, m_hubName);
    m_client->fetchEnumAccess(m_profile, m_hubName);
    m_client->fetchEnumLink(m_profile, m_hubName);
    m_client->fetchHubLog(m_profile, m_hubName);
    m_client->fetchEnumMacTable(m_profile, m_hubName);
    m_client->fetchEnumIpTable(m_profile, m_hubName);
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

    const int acRow = m_acTable ? m_acTable->currentRow() : -1;
    const bool hasAc = (acRow >= 0 && acRow < m_acList.size());
    if (m_editAcBtn)
        m_editAcBtn->setEnabled(hasAc);
    if (m_deleteAcBtn)
        m_deleteAcBtn->setEnabled(hasAc);
    if (m_moveUpAcBtn)
        m_moveUpAcBtn->setEnabled(hasAc && acRow > 0);
    if (m_moveDownAcBtn)
        m_moveDownAcBtn->setEnabled(hasAc && acRow + 1 < m_acList.size());

    const int pfRow = m_accessTable ? m_accessTable->currentRow() : -1;
    const bool hasPf = (pfRow >= 0 && pfRow < m_accessList.size());
    if (m_editAccessBtn)
        m_editAccessBtn->setEnabled(hasPf);
    if (m_deleteAccessBtn)
        m_deleteAccessBtn->setEnabled(hasPf);
    if (m_toggleAccessBtn)
        m_toggleAccessBtn->setEnabled(hasPf);
    if (m_moveUpAccessBtn)
        m_moveUpAccessBtn->setEnabled(hasPf && pfRow > 0);
    if (m_moveDownAccessBtn)
        m_moveDownAccessBtn->setEnabled(hasPf && pfRow + 1 < m_accessList.size());
    const int accessRow = m_accessTable ? m_accessTable->currentRow() : -1;

    const int linkRow = m_linkTable ? m_linkTable->currentRow() : -1;
    const bool hasLink = (linkRow >= 0 && linkRow < m_links.size());
    if (m_editLinkBtn)
        m_editLinkBtn->setEnabled(hasLink);
    if (m_deleteLinkBtn)
        m_deleteLinkBtn->setEnabled(hasLink);
    if (m_statusLinkBtn)
        m_statusLinkBtn->setEnabled(hasLink);
    if (m_onlineLinkBtn)
        m_onlineLinkBtn->setEnabled(hasLink && !m_links[linkRow].online);
    if (m_offlineLinkBtn)
        m_offlineLinkBtn->setEnabled(hasLink && m_links[linkRow].online);
    if (m_deleteMacBtn && m_macTable && m_macTable->selectionModel())
        m_deleteMacBtn->setEnabled(!m_macTable->selectionModel()->selectedRows().isEmpty());
    if (m_deleteIpBtn && m_ipTable && m_ipTable->selectionModel())
        m_deleteIpBtn->setEnabled(!m_ipTable->selectionModel()->selectedRows().isEmpty());
    if (m_sessionDetailBtn && m_sessionTable)
        m_sessionDetailBtn->setEnabled(m_sessionTable->currentRow() >= 0);
}

// --- Users Tab Slots & Editor ---

void HubManageDialog::onCreateUser()
{
    UserDetail initial;
    initial.hubName = m_hubName;
    openUserEditor(false, initial);
}

void HubManageDialog::onEditUser()
{
    const int row = m_userTable->currentRow();
    if (row < 0 || row >= m_users.size())
        return;

    m_statusLabel->showProgress(tr("Loading user details..."));
    m_client->fetchUser(m_profile, m_hubName, m_users[row].name);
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

void HubManageDialog::openUserEditor(bool isEdit, const UserDetail &existing)
{
    QDialog dlg(this);
    dlg.setWindowTitle(isEdit ? tr("Edit User - %1").arg(existing.name) : tr("Create New User"));
    dlg.resize(540, 480);

    auto *layout = new QVBoxLayout(&dlg);
    auto *subTabs = new QTabWidget();

    // --- Sub-tab 1: Basic, Expiration & Auth ---
    auto *basicTab = new QWidget();
    auto *basicLayout = new QVBoxLayout(basicTab);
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

    // Account Expiration Date/Time
    QDateTime parsedExpire = QDateTime::fromString(existing.expireTime, Qt::ISODateWithMs);
    if (!parsedExpire.isValid())
        parsedExpire = QDateTime::fromString(existing.expireTime, Qt::ISODate);
    const bool hasExpiration = parsedExpire.isValid() && parsedExpire.toUTC().date().year() > 1970;

    auto *expireRow = new QHBoxLayout();
    auto *hasExpireCheck = new QCheckBox(tr("Set Expiration:"));
    hasExpireCheck->setChecked(hasExpiration);
    auto *expireEdit = new QDateTimeEdit(hasExpiration ? parsedExpire.toLocalTime()
                                                       : QDateTime::currentDateTime().addYears(1));
    expireEdit->setDisplayFormat(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
    expireEdit->setCalendarPopup(true);
    expireEdit->setEnabled(hasExpiration);
    connect(hasExpireCheck, &QCheckBox::toggled, expireEdit, &QDateTimeEdit::setEnabled);
    expireRow->addWidget(hasExpireCheck);
    expireRow->addWidget(expireEdit, 1);

    // All 6 SoftEther authentication methods
    auto *authCombo = new QComboBox();
    authCombo->addItem(tr("Password Authentication"), 1);
    authCombo->addItem(tr("Anonymous Authentication"), 0);
    authCombo->addItem(tr("User Certificate Authentication"), 2);
    authCombo->addItem(tr("Root (Signed) Certificate Authentication"), 3);
    authCombo->addItem(tr("RADIUS Authentication"), 4);
    authCombo->addItem(tr("NT Domain Authentication"), 5);
    const QString authReason = tr("This authentication method is unavailable on this server.");
    if (m_caps.enterpriseRestricted)
    {
        for (int type : {2, 3, 4, 5})
            disableChoice(authCombo, type, authReason);
        authCombo->setToolTip(tr("Only password and anonymous authentication are available on this server."));
    }
    else if (m_caps.radiusUnavailable)
        disableChoice(authCombo, 4, authReason);

    form->addRow(tr("User Name:"), nameEdit);
    form->addRow(tr("Full Name:"), realnameEdit);
    form->addRow(tr("Group:"), groupCombo);
    form->addRow(tr("Note:"), noteEdit);
    form->addRow(tr("Expiration:"), expireRow);
    form->addRow(tr("Authentication Method:"), authCombo);
    basicLayout->addLayout(form);

    // Auth method specific parameter stack
    auto *authStack = new QStackedWidget();

    // Page 0: Password (authType == 1)
    auto *pwPage = new QWidget();
    auto *pwForm = new QFormLayout(pwPage);
    auto *pwEdit = new PasswordEdit();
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

    QByteArray loadedCertDer = existing.userCertDer;
    connect(loadCertBtn, &QPushButton::clicked, &dlg,
        [&]()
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

    connect(createCertBtn, &QPushButton::clicked, &dlg,
        [&]()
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
            auto *p12PassEdit = new PasswordEdit();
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
    auto *rootCnEdit = new QLineEdit(existing.rootCertCommonName);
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

    basicLayout->addWidget(authStack);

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

    subTabs->addTab(basicTab, tr("General & Auth"));

    // --- Sub-tab 2: Security Policy ---
    auto *policyWidget = new PolicyEditorWidget(existing.policy);
    subTabs->addTab(policyWidget, tr("Security Policy"));

    layout->addWidget(subTabs);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    // A restricted account may already exist. Never silently change its method.
    const auto updateAuthAvailability = [this, authCombo, authStack, buttons, authReason] {
        const int type = authCombo->currentData().toInt();
        const bool blocked = (m_caps.enterpriseRestricted && type >= 2) ||
                             (m_caps.radiusUnavailable && type == 4);
        authStack->setEnabled(!blocked);
        auto *ok = buttons->button(QDialogButtonBox::Ok);
        ok->setEnabled(!blocked);
        ok->setToolTip(blocked ? authReason : QString());
    };
    connect(authCombo, &QComboBox::currentIndexChanged, &dlg, updateAuthAvailability);
    updateAuthAvailability();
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
    req.hubName = m_hubName;
    req.name = userName;
    req.groupName = groupCombo->currentData().toString();
    req.realname = realnameEdit->text().trimmed();
    req.note = noteEdit->text().trimmed();
    req.authType = authType;
    req.password = pwEdit->text();
    req.updatePassword = !pwEdit->text().isEmpty() || !isEdit;
    req.existingHashedKey = existing.hashedKey;
    req.existingNtLmSecureHash = existing.ntLmSecureHash;
    req.userCertDer = loadedCertDer;
    req.rootCertCommonName = rootCnEdit->text().trimmed();
    req.expireTime = hasExpireCheck->isChecked()
                         ? expireEdit->dateTime().toUTC().toString(Qt::ISODateWithMs)
                         : QStringLiteral("1970-01-01T00:00:00.000Z");
    req.policy = policyWidget->policy();

    m_client->saveUserFull(m_profile, isEdit, req);
}

// --- Groups Tab Slots & Editor ---

void HubManageDialog::onCreateGroup()
{
    GroupDetail initial;
    initial.hubName = m_hubName;
    openGroupEditor(false, initial);
}

void HubManageDialog::onEditGroup()
{
    const int row = m_groupTable->currentRow();
    if (row < 0 || row >= m_groups.size())
        return;

    m_statusLabel->showProgress(tr("Loading group details..."));
    m_client->fetchGroup(m_profile, m_hubName, m_groups[row].name);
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

void HubManageDialog::openGroupEditor(bool isEdit, const GroupDetail &existing)
{
    QDialog dlg(this);
    dlg.setWindowTitle(isEdit ? tr("Edit Group - %1").arg(existing.name) : tr("Create New Group"));
    dlg.resize(520, 440);

    auto *layout = new QVBoxLayout(&dlg);
    auto *subTabs = new QTabWidget();

    auto *basicTab = new QWidget();
    auto *form = new QFormLayout(basicTab);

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
    subTabs->addTab(basicTab, tr("General"));

    auto *policyWidget = new PolicyEditorWidget(existing.policy);
    subTabs->addTab(policyWidget, tr("Security Policy"));

    layout->addWidget(subTabs);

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

    GroupDetail out;
    out.hubName = m_hubName;
    out.name = groupName;
    out.realname = realnameEdit->text().trimmed();
    out.note = noteEdit->text().trimmed();
    out.policy = policyWidget->policy();

    m_client->saveGroupFull(m_profile, isEdit, out);
}

// --- Sessions Tab Slots ---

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

void HubManageDialog::onShowSessionStatus()
{
    const int row = m_sessionTable->currentRow();
    if (row < 0)
        return;
    const QString sessionName = m_sessionTable->item(row, 0)->text();
    m_client->fetchSessionStatus(m_profile, m_hubName, sessionName);
}

void HubManageDialog::showSessionStatus(const QString &profileId, const SessionStatusInfo &st)
{
    if (profileId != m_profile.id || st.hubName != m_hubName)
        return;

    QStringList lines;
    lines << tr("Session Name: %1").arg(st.name)
          << tr("User / Real User: %1 / %2").arg(st.username, st.realUsername)
          << tr("Group: %1").arg(st.groupName.isEmpty() ? tr("(None)") : st.groupName)
          << tr("Client IP / Host: %1 (%2)").arg(st.clientIp, st.clientHostname)
          << tr("Client Product: %1 (Ver %2 Build %3)").arg(st.clientProductName).arg(st.clientProductVer).arg(st.clientProductBuild)
          << tr("Cipher / Encrypt / Compress: %1 / %2 / %3")
                 .arg(st.cipherName.isEmpty() ? QStringLiteral("-") : st.cipherName,
                      st.useEncrypt ? tr("Yes") : tr("No"),
                      st.useCompress ? tr("Yes") : tr("No"))
          << tr("TCP Connections: %1 / %2 (Half: %3)")
                 .arg(st.currentNumTcp)
                 .arg(st.maxNumTcp)
                 .arg(st.halfConnection ? tr("Yes") : tr("No"))
          << tr("VLAN ID: %1").arg(st.vlanId == 0 ? tr("None") : QString::number(st.vlanId))
          << tr("Session Key: %1").arg(st.sessionKey)
          << tr("Connected Since: %1").arg(st.startTime);
    if (!st.lastCommTime.isEmpty())
        lines << tr("Last Comm: %1").arg(st.lastCommTime);
    lines << QStringLiteral("---")
          << tr("Recv Unicast: %1 bytes (%2 packets)").arg(st.recvUnicastBytes).arg(st.recvUnicastCount)
          << tr("Recv Broadcast: %1 bytes (%2 packets)").arg(st.recvBroadcastBytes).arg(st.recvBroadcastCount)
          << tr("Send Unicast: %1 bytes (%2 packets)").arg(st.sendUnicastBytes).arg(st.sendUnicastCount)
          << tr("Send Broadcast: %1 bytes (%2 packets)").arg(st.sendBroadcastBytes).arg(st.sendBroadcastCount);

    QMessageBox::information(this, tr("Session Status - %1").arg(st.name), lines.join(QLatin1Char('\n')));
}

// --- Auth Settings Tab Slots (RADIUS & Trusted Root CA) ---

void HubManageDialog::onSaveRadius()
{
    HubRadiusConfig cfg;
    if (m_useRadiusCheck->isChecked())
    {
        cfg.radiusServerName = m_radiusHostEdit->text().trimmed();
        // SoftEther's ParseToken also accepts spaces and tabs between hosts.
        if (!cfg.radiusServerName.contains(QRegularExpression(QStringLiteral("[^,;\\s]"))))
        {
            QMessageBox::warning(this, tr("Input Error"), tr("Please enter a RADIUS server host name or IP."));
            return;
        }
        // SoftEther 4.44 stores the entire list in RadiusServerName[MAX_HOST_NAME_LEN + 1].
        if (cfg.radiusServerName.toUtf8().size() > 255)
        {
            QMessageBox::warning(this, tr("Input Error"),
                                 tr("The RADIUS host list must fit in 255 bytes, including separators."));
            return;
        }
        cfg.radiusPort = static_cast<quint32>(m_radiusPortSpin->value());
        cfg.radiusSecret = m_radiusSecretEdit->text();
        cfg.radiusRetryInterval = static_cast<quint32>(m_radiusRetrySpin->value());
    }
    else
    {
        cfg.radiusServerName = QString();
        cfg.radiusPort = 1812;
        cfg.radiusSecret = QString();
        cfg.radiusRetryInterval = 500;
    }

    m_statusLabel->showProgress(tr("Saving RADIUS settings..."));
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

// --- SecureNAT Tab Slots ---

void HubManageDialog::onEnableSecureNat()
{
    if (QMessageBox::question(
            this,
            tr("Enable SecureNAT"),
            tr("Enable SecureNAT (Virtual NAT and Virtual DHCP Server) on Virtual HUB \"%1\"?\n"
               "Warning: Do not enable SecureNAT if this Virtual HUB is already bridged to a physical LAN "
               "with an active DHCP server, as it may cause IP conflicts.")
                .arg(m_hubName),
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
    opt.macAddress = m_snatMacEdit->text().trimmed();
    opt.ipAddress = m_snatIpEdit->text().trimmed();
    opt.mask = m_snatMaskEdit->text().trimmed();

    opt.useNat = m_snatUseNatCheck->isChecked();
    opt.mtu = static_cast<quint32>(m_snatMtuSpin->value());
    opt.natTcpTimeout = static_cast<quint32>(m_snatTcpTimeoutSpin->value());
    opt.natUdpTimeout = static_cast<quint32>(m_snatUdpTimeoutSpin->value());
    opt.saveLog = m_snatSaveLogCheck->isChecked();

    opt.useDhcp = m_snatUseDhcpCheck->isChecked();
    opt.dhcpLeaseIPStart = m_snatDhcpStartEdit->text().trimmed();
    opt.dhcpLeaseIPEnd = m_snatDhcpEndEdit->text().trimmed();
    opt.dhcpSubnetMask = m_snatDhcpMaskEdit->text().trimmed();
    opt.dhcpExpireTimeSpan = static_cast<quint32>(m_snatDhcpExpireSpin->value());
    opt.dhcpGatewayAddress = m_snatDhcpGwEdit->text().trimmed();
    opt.dhcpDnsServerAddress = m_snatDhcpDns1Edit->text().trimmed();
    opt.dhcpDnsServerAddress2 = m_snatDhcpDns2Edit->text().trimmed();
    opt.dhcpDomainName = m_snatDhcpDomainEdit->text().trimmed();
    opt.applyDhcpPushRoutes = !m_caps.pushRoutesUnavailable;
    if (opt.applyDhcpPushRoutes)
        opt.dhcpPushRoutes = m_snatDhcpRoutesEdit->text().trimmed();

    m_statusLabel->showProgress(tr("Saving SecureNAT settings..."));
    m_client->saveSecureNatOption(m_profile, m_hubName, opt);
}

void HubManageDialog::onShowSecureNatTables()
{
    auto *dlg = new QDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setWindowTitle(tr("SecureNAT Tables - %1").arg(m_hubName));
    dlg->resize(760, 460);

    auto *layout = new QVBoxLayout(dlg);
    auto *tabs = new QTabWidget(dlg);

    // NAT Table
    auto *natTable = new QTableWidget(0, 7, tabs);
    natTable->setHorizontalHeaderLabels({tr("ID"), tr("Protocol"), tr("Source"), tr("Destination"),
                                         tr("Send / Recv (Bytes)"), tr("Created"), tr("Last Comm")});
    natTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    natTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    tabs->addTab(natTable, tr("Virtual NAT Sessions"));

    // DHCP Table
    auto *dhcpTable = new QTableWidget(0, 5, tabs);
    dhcpTable->setHorizontalHeaderLabels({tr("ID"), tr("IP Address"), tr("MAC Address"), tr("Hostname"), tr("Expires")});
    dhcpTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    dhcpTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    tabs->addTab(dhcpTable, tr("Virtual DHCP Leases"));

    layout->addWidget(tabs);

    auto *btnRow = new QHBoxLayout();
    auto *refreshBtn = new QPushButton(tr("Refresh"), dlg);
    auto *closeBtn = new QPushButton(tr("Close"), dlg);
    auto *status = new DialogStatus(dlg);
    status->follow(tabs);
    btnRow->addWidget(status, 1);
    btnRow->addWidget(refreshBtn);
    btnRow->addWidget(closeBtn);
    layout->addLayout(btnRow);

    auto protoName = [](quint32 p) -> QString
    {
        switch (p)
        {
        case 0:
            return QStringLiteral("TCP");
        case 1:
            return QStringLiteral("UDP");
        case 2:
            return QStringLiteral("DNS");
        case 3:
            return QStringLiteral("ICMP");
        default:
            return QString::number(p);
        }
    };

    connect(m_client, &SoftEtherRpcClient::enumNatReceived, dlg,
        [this, status, natTable, protoName](const QString &profileId, const QString &hubName, const QList<NatTableEntry> &entries)
        {
            if (profileId != m_profile.id || hubName != m_hubName)
                return;
            natTable->setRowCount(entries.size());
            for (int r = 0; r < entries.size(); ++r)
            {
                const auto &e = entries.at(r);
                natTable->setItem(r, 0, new QTableWidgetItem(QString::number(e.id)));
                natTable->setItem(r, 1, new QTableWidgetItem(protoName(e.protocol)));
                natTable->setItem(r, 2, new QTableWidgetItem(QStringLiteral("%1:%2").arg(e.srcHost).arg(e.srcPort)));
                natTable->setItem(r, 3, new QTableWidgetItem(QStringLiteral("%1:%2").arg(e.destHost).arg(e.destPort)));
                natTable->setItem(r, 4, new QTableWidgetItem(QStringLiteral("%1 / %2").arg(e.sendSize).arg(e.recvSize)));
                natTable->setItem(r, 5, new QTableWidgetItem(e.createdTime));
                natTable->setItem(r, 6, new QTableWidgetItem(e.lastCommTime));
            }
            natTable->resizeColumnsToContents();
            status->loaded("EnumNat");
        });

    connect(m_client, &SoftEtherRpcClient::enumDhcpReceived, dlg,
        [this, status, dhcpTable](const QString &profileId, const QString &hubName, const QList<DhcpLeaseEntry> &entries)
        {
            if (profileId != m_profile.id || hubName != m_hubName)
                return;
            dhcpTable->setRowCount(entries.size());
            for (int r = 0; r < entries.size(); ++r)
            {
                const auto &e = entries.at(r);
                dhcpTable->setItem(r, 0, new QTableWidgetItem(QString::number(e.id)));
                dhcpTable->setItem(r, 1, new QTableWidgetItem(e.ipAddress));
                dhcpTable->setItem(r, 2, new QTableWidgetItem(e.macAddress));
                dhcpTable->setItem(r, 3, new QTableWidgetItem(e.hostname));
                dhcpTable->setItem(r, 4, new QTableWidgetItem(e.expireTime));
            }
            dhcpTable->resizeColumnsToContents();
            status->loaded("EnumDhcp");
        });

    connect(m_client, &SoftEtherRpcClient::rpcError, dlg,
        [this, status, natTable, dhcpTable](const RpcFailure &failure) {
            if (failure.profileId != m_profile.id || failure.hub != m_hubName ||
                (failure.method != "EnumNat" && failure.method != "EnumDhcp"))
                return;
            status->loaded(failure.method, false);
            status->showMessage(rpcFailureSummary(failure), failure.method == "EnumNat" ? natTable : dhcpTable);
        });
    auto fetchBoth = [this, status, refreshBtn](bool manual)
    {
        status->beginLoad({"EnumNat", "EnumDhcp"}, manual, refreshBtn);
        m_client->fetchEnumNat(m_profile, m_hubName);
        m_client->fetchEnumDhcp(m_profile, m_hubName);
    };
    connect(refreshBtn, &QPushButton::clicked, dlg, [fetchBoth] { fetchBoth(true); });
    connect(closeBtn, &QPushButton::clicked, dlg, &QDialog::accept);

    fetchBoth(false);
    dlg->exec();
}

// --- Virtual HUB Properties Tab Slots ---

void HubManageDialog::onSaveHubProperties()
{
    HubProperties props = m_hubProps;
    props.hubName = m_hubName;
    props.maxSession = static_cast<quint32>(m_maxSessionSpin->value());
    props.noEnum = m_noEnumCheck->isChecked();

    if (m_changeHubPassCheck->isChecked())
    {
        const QString p1 = m_hubPassEdit->text();
        const QString p2 = m_hubPassConfirmEdit->text();
        if (p1 != p2)
        {
            QMessageBox::warning(this, tr("Password Mismatch"),
                                 tr("The new Virtual HUB administrator passwords do not match."));
            return;
        }
        props.adminPasswordPlainText = p1;
    }
    else
    {
        props.adminPasswordPlainText.clear();
    }

    m_statusLabel->showProgress(tr("Saving Virtual HUB properties..."));
    m_client->saveHub(m_profile, props);
}

void HubManageDialog::onShowHubStatus()
{
    m_client->fetchHubStatus(m_profile, m_hubName);
}

void HubManageDialog::showHubStatus(const QString &profileId, const HubStatusInfo &st)
{
    if (profileId != m_profile.id || st.hubName != m_hubName)
        return;

    QStringList lines;
    lines << tr("Virtual HUB: %1 (%2)").arg(st.hubName, st.online ? tr("Online") : tr("Offline"))
          << tr("SecureNAT: %1").arg(st.secureNatEnabled ? tr("Enabled") : tr("Disabled"))
          << tr("Sessions: %1 (Client: %2, Bridge: %3)").arg(st.numSessions).arg(st.numSessionsClient).arg(st.numSessionsBridge)
          << tr("Users / Groups: %1 / %2").arg(st.numUsers).arg(st.numGroups)
          << tr("MAC Tables / IP Tables: %1 / %2").arg(st.numMacTables).arg(st.numIpTables)
          << tr("Access Lists: %1").arg(st.numAccessLists)
          << tr("Total Logins: %1").arg(st.numLogin)
          << tr("Created Time: %1").arg(st.createdTime)
          << tr("Last Comm Time: %1").arg(st.lastCommTime)
          << tr("Last Login Time: %1").arg(st.lastLoginTime)
          << QStringLiteral("---")
          << tr("Recv Unicast: %1 bytes").arg(st.recvUnicastBytes)
          << tr("Recv Broadcast: %1 bytes").arg(st.recvBroadcastBytes)
          << tr("Send Unicast: %1 bytes").arg(st.sendUnicastBytes)
          << tr("Send Broadcast: %1 bytes").arg(st.sendBroadcastBytes);

    QMessageBox::information(this, tr("Virtual HUB Status - %1").arg(st.hubName), lines.join(QLatin1Char('\n')));
}

// --- Source IP Access Control List (ACList) Tab Slots ---

void HubManageDialog::rebuildAcTable()
{
    m_acTable->setRowCount(m_acList.size());
    for (int row = 0; row < m_acList.size(); ++row)
    {
        auto &item = m_acList[row];
        item.priority = static_cast<quint32>(row + 1);

        m_acTable->setItem(row, 0, new QTableWidgetItem(QString::number(item.priority)));
        m_acTable->setItem(row, 1, new QTableWidgetItem(item.deny ? tr("Deny") : tr("Allow")));
        m_acTable->setItem(row, 2, new QTableWidgetItem(item.ipAddress));
        m_acTable->setItem(row, 3, new QTableWidgetItem(item.masked ? item.subnetMask : tr("(Single Host)")));
    }
}

void HubManageDialog::onAddAcItem()
{
    openAcItemEditor(false);
}

void HubManageDialog::onEditAcItem()
{
    if (m_acTable->currentRow() >= 0)
        openAcItemEditor(true);
}

void HubManageDialog::onDeleteAcItem()
{
    const int row = m_acTable->currentRow();
    if (row < 0 || row >= m_acList.size())
        return;

    m_acList.removeAt(row);
    rebuildAcTable();
    updateButtonStates();
}

void HubManageDialog::onMoveAcItemUp()
{
    const int row = m_acTable->currentRow();
    if (row <= 0 || row >= m_acList.size())
        return;

    m_acList.swapItemsAt(row, row - 1);
    rebuildAcTable();
    m_acTable->selectRow(row - 1);
}

void HubManageDialog::onMoveAcItemDown()
{
    const int row = m_acTable->currentRow();
    if (row < 0 || row + 1 >= m_acList.size())
        return;

    m_acList.swapItemsAt(row, row + 1);
    rebuildAcTable();
    m_acTable->selectRow(row + 1);
}

void HubManageDialog::onSaveAcList()
{
    m_statusLabel->showProgress(tr("Saving Source IP access control list..."));
    m_client->saveAcList(m_profile, m_hubName, m_acList);
}

void HubManageDialog::openAcItemEditor(bool isEdit)
{
    const int row = m_acTable->currentRow();
    AcListItem current;
    if (isEdit)
    {
        if (row < 0 || row >= m_acList.size())
            return;
        current = m_acList[row];
    }

    QDialog dlg(this);
    dlg.setWindowTitle(isEdit ? tr("Edit Source IP Rule") : tr("Add Source IP Rule"));
    dlg.resize(400, 210);

    auto *layout = new QVBoxLayout(&dlg);
    auto *form = new QFormLayout();

    auto *actionCombo = new QComboBox();
    actionCombo->addItem(tr("Allow Connection"), false);
    actionCombo->addItem(tr("Deny Connection"), true);
    actionCombo->setCurrentIndex(current.deny ? 1 : 0);

    auto *ipEdit = new QLineEdit(current.ipAddress);
    ipEdit->setPlaceholderText(tr("e.g. 203.0.113.10 or 192.168.1.0"));

    auto *maskedCheck = new QCheckBox(tr("Specify Subnet Mask (Network Range)"));
    maskedCheck->setChecked(current.masked);

    auto *maskEdit = new QLineEdit(current.masked ? current.subnetMask : QStringLiteral("255.255.255.0"));
    maskEdit->setPlaceholderText(tr("e.g. 255.255.255.0"));
    maskEdit->setEnabled(current.masked);

    connect(maskedCheck, &QCheckBox::toggled, maskEdit, &QLineEdit::setEnabled);

    form->addRow(tr("Action:"), actionCombo);
    form->addRow(tr("Source IP Address:"), ipEdit);
    form->addRow(QString(), maskedCheck);
    form->addRow(tr("Subnet Mask:"), maskEdit);
    layout->addLayout(form);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    layout->addWidget(buttons);

    if (dlg.exec() != QDialog::Accepted)
        return;

    const QString ip = ipEdit->text().trimmed();
    if (ip.isEmpty())
    {
        QMessageBox::warning(this, tr("Input Error"), tr("Please enter a source IP address."));
        return;
    }

    const bool masked = maskedCheck->isChecked();
    const QString mask = maskEdit->text().trimmed();
    if (masked && mask.isEmpty())
    {
        QMessageBox::warning(this, tr("Input Error"), tr("Please enter a subnet mask."));
        return;
    }

    current.deny = actionCombo->currentData().toBool();
    current.ipAddress = ip;
    current.masked = masked;
    current.subnetMask = masked ? mask : QStringLiteral("255.255.255.255");

    if (isEdit)
        m_acList[row] = current;
    else
        m_acList.append(current);

    rebuildAcTable();
    updateButtonStates();
}

// --- Packet Filtering (Access List) Tab Slots & Editor ---

namespace
{
    QString protocolSummary(const AccessListItem &item)
    {
        QString proto;
        switch (item.protocol)
        {
        case 0:
            proto = QObject::tr("All");
            break;
        case 1:
            proto = QStringLiteral("ICMPv4");
            break;
        case 2:
            proto = QStringLiteral("IGMP");
            break;
        case 6:
            proto = QStringLiteral("TCP");
            break;
        case 17:
            proto = QStringLiteral("UDP");
            break;
        case 58:
            proto = QStringLiteral("ICMPv6");
            break;
        default:
            proto = QObject::tr("Proto %1").arg(item.protocol);
            break;
        }

        if (item.protocol == 6 || item.protocol == 17)
        {
            QStringList ports;
            if (item.srcPortStart > 0)
            {
                ports << (item.srcPortEnd > item.srcPortStart
                              ? QString("src:%1-%2").arg(item.srcPortStart).arg(item.srcPortEnd)
                              : QString("src:%1").arg(item.srcPortStart));
            }
            if (item.destPortStart > 0)
            {
                ports << (item.destPortEnd > item.destPortStart
                              ? QString("dst:%1-%2").arg(item.destPortStart).arg(item.destPortEnd)
                              : QString("dst:%1").arg(item.destPortStart));
            }
            if (!ports.isEmpty())
                proto += QString(" (%1)").arg(ports.join(", "));
        }
        return proto;
    }

    QString endpointSummary(bool isIPv6, const QString &ip, const QString &mask, const QString &user, bool checkMac, const QString &mac)
    {
        QStringList parts;
        const QString anyIp = isIPv6 ? QStringLiteral("::") : QStringLiteral("0.0.0.0");
        if (!ip.isEmpty() && ip != anyIp)
        {
            parts << (mask.isEmpty() || mask == anyIp ? ip : QString("%1/%2").arg(ip, mask));
        }
        if (!user.isEmpty())
            parts << QString("user:%1").arg(user);
        if (checkMac && !mac.isEmpty())
            parts << QString("mac:%1").arg(mac);

        return parts.isEmpty() ? QObject::tr("Any") : parts.join(", ");
    }
} // namespace

void HubManageDialog::rebuildAccessTable()
{
    m_accessTable->setRowCount(m_accessList.size());
    for (int row = 0; row < m_accessList.size(); ++row)
    {
        auto &item = m_accessList[row];
        item.priority = static_cast<quint32>((row + 1) * 10);

        const QString srcStr = endpointSummary(item.isIPv6, item.srcIpAddress, item.srcSubnetMask,
                                               item.srcUsername, item.checkSrcMac, item.srcMacAddress);
        const QString dstStr = endpointSummary(item.isIPv6, item.destIpAddress, item.destSubnetMask,
                                               item.destUsername, item.checkDstMac, item.dstMacAddress);

        m_accessTable->setItem(row, 0, new QTableWidgetItem(QString::number(item.priority)));
        m_accessTable->setItem(row, 1, new QTableWidgetItem(item.active ? tr("Enabled") : tr("Disabled")));
        m_accessTable->setItem(row, 2, new QTableWidgetItem(item.discard ? tr("Discard") : tr("Pass")));
        m_accessTable->setItem(row, 3, new QTableWidgetItem(protocolSummary(item)));
        m_accessTable->setItem(row, 4, new QTableWidgetItem(srcStr));
        m_accessTable->setItem(row, 5, new QTableWidgetItem(dstStr));
        m_accessTable->setItem(row, 6, new QTableWidgetItem(item.note));
    }
}

void HubManageDialog::onAddAccessItem()
{
    openAccessItemEditor(false);
}

void HubManageDialog::onEditAccessItem()
{
    if (m_accessTable->currentRow() >= 0)
        openAccessItemEditor(true);
}

void HubManageDialog::onDeleteAccessItem()
{
    const int row = m_accessTable->currentRow();
    if (row < 0 || row >= m_accessList.size())
        return;

    m_accessList.removeAt(row);
    rebuildAccessTable();
    updateButtonStates();
}

void HubManageDialog::onToggleAccessItemActive()
{
    const int row = m_accessTable->currentRow();
    if (row < 0 || row >= m_accessList.size())
        return;

    m_accessList[row].active = !m_accessList[row].active;
    rebuildAccessTable();
    m_accessTable->selectRow(row);
}

void HubManageDialog::onMoveAccessItemUp()
{
    const int row = m_accessTable->currentRow();
    if (row <= 0 || row >= m_accessList.size())
        return;

    m_accessList.swapItemsAt(row, row - 1);
    rebuildAccessTable();
    m_accessTable->selectRow(row - 1);
}

void HubManageDialog::onMoveAccessItemDown()
{
    const int row = m_accessTable->currentRow();
    if (row < 0 || row + 1 >= m_accessList.size())
        return;

    m_accessList.swapItemsAt(row, row + 1);
    rebuildAccessTable();
    m_accessTable->selectRow(row + 1);
}

void HubManageDialog::onSaveAccessList()
{
    m_statusLabel->showProgress(tr("Saving packet filter access list..."));
    m_client->saveAccessList(m_profile, m_hubName, m_accessList);
}

void HubManageDialog::openAccessItemEditor(bool isEdit)
{
    const int row = m_accessTable->currentRow();
    AccessListItem current;
    if (isEdit)
    {
        if (row < 0 || row >= m_accessList.size())
            return;
        current = m_accessList[row];
    }

    QDialog dlg(this);
    dlg.setWindowTitle(isEdit ? tr("Edit Packet Filter Rule") : tr("Add Packet Filter Rule"));
    dlg.resize(560, 520);

    auto *mainLayout = new QVBoxLayout(&dlg);
    auto *subTabs = new QTabWidget();

    // --- Sub-tab 1: Basic & IP / Protocol ---
    auto *basicTab = new QWidget();
    auto *basicForm = new QFormLayout(basicTab);

    auto *noteEdit = new QLineEdit(current.note);
    noteEdit->setPlaceholderText(tr("Rule description / memo"));

    auto *activeCheck = new QCheckBox(tr("Enable this packet filter rule"));
    activeCheck->setChecked(current.active);

    auto *actionCombo = new QComboBox();
    actionCombo->addItem(tr("Pass Packet"), false);
    actionCombo->addItem(tr("Discard Packet"), true);
    actionCombo->setCurrentIndex(current.discard ? 1 : 0);

    auto *ipVerCombo = new QComboBox();
    ipVerCombo->addItem(tr("IPv4"), false);
    ipVerCombo->addItem(tr("IPv6"), true);
    ipVerCombo->setCurrentIndex(current.isIPv6 ? 1 : 0);

    auto *srcIpEdit = new QLineEdit(current.srcIpAddress);
    auto *srcMaskEdit = new QLineEdit(current.srcSubnetMask);
    auto *dstIpEdit = new QLineEdit(current.destIpAddress);
    auto *dstMaskEdit = new QLineEdit(current.destSubnetMask);

    srcIpEdit->setPlaceholderText(tr("0.0.0.0 or :: for any"));
    srcMaskEdit->setPlaceholderText(tr("255.255.255.0 or ffff:ffff::"));
    dstIpEdit->setPlaceholderText(tr("0.0.0.0 or :: for any"));
    dstMaskEdit->setPlaceholderText(tr("255.255.255.0 or ffff:ffff::"));

    auto *protoCombo = new QComboBox();
    protoCombo->addItem(tr("All Protocols (0)"), 0);
    protoCombo->addItem(tr("TCP (6)"), 6);
    protoCombo->addItem(tr("UDP (17)"), 17);
    protoCombo->addItem(tr("ICMPv4 (1)"), 1);
    protoCombo->addItem(tr("ICMPv6 (58)"), 58);
    protoCombo->addItem(tr("IGMP (2)"), 2);
    const int pIdx = protoCombo->findData(current.protocol);
    if (pIdx >= 0)
    {
        protoCombo->setCurrentIndex(pIdx);
    }
    else
    {
        protoCombo->addItem(tr("Custom (%1)").arg(current.protocol), current.protocol);
        protoCombo->setCurrentIndex(protoCombo->count() - 1);
    }

    auto *srcPortStartSpin = new QSpinBox();
    srcPortStartSpin->setRange(0, 65535);
    srcPortStartSpin->setSpecialValueText(tr("Any"));
    srcPortStartSpin->setValue(static_cast<int>(current.srcPortStart));

    auto *srcPortEndSpin = new QSpinBox();
    srcPortEndSpin->setRange(0, 65535);
    srcPortEndSpin->setSpecialValueText(tr("Same / Any"));
    srcPortEndSpin->setValue(static_cast<int>(current.srcPortEnd));

    auto *dstPortStartSpin = new QSpinBox();
    dstPortStartSpin->setRange(0, 65535);
    dstPortStartSpin->setSpecialValueText(tr("Any"));
    dstPortStartSpin->setValue(static_cast<int>(current.destPortStart));

    auto *dstPortEndSpin = new QSpinBox();
    dstPortEndSpin->setRange(0, 65535);
    dstPortEndSpin->setSpecialValueText(tr("Same / Any"));
    dstPortEndSpin->setValue(static_cast<int>(current.destPortEnd));

    auto syncPortEnabled = [&]()
    {
        const quint32 p = protoCombo->currentData().toUInt();
        const bool isTcpUdp = (p == 6 || p == 17);
        srcPortStartSpin->setEnabled(isTcpUdp);
        srcPortEndSpin->setEnabled(isTcpUdp);
        dstPortStartSpin->setEnabled(isTcpUdp);
        dstPortEndSpin->setEnabled(isTcpUdp);
    };
    connect(protoCombo, &QComboBox::currentIndexChanged, &dlg, syncPortEnabled);
    syncPortEnabled();

    basicForm->addRow(tr("Memo / Note:"), noteEdit);
    basicForm->addRow(QString(), activeCheck);
    basicForm->addRow(tr("Action:"), actionCombo);
    basicForm->addRow(tr("IP Version:"), ipVerCombo);
    basicForm->addRow(tr("Source IP Address:"), srcIpEdit);
    basicForm->addRow(tr("Source Subnet Mask:"), srcMaskEdit);
    basicForm->addRow(tr("Destination IP Address:"), dstIpEdit);
    basicForm->addRow(tr("Destination Subnet Mask:"), dstMaskEdit);
    basicForm->addRow(tr("Protocol:"), protoCombo);
    basicForm->addRow(tr("Source Port Start:"), srcPortStartSpin);
    basicForm->addRow(tr("Source Port End:"), srcPortEndSpin);
    basicForm->addRow(tr("Destination Port Start:"), dstPortStartSpin);
    basicForm->addRow(tr("Destination Port End:"), dstPortEndSpin);

    subTabs->addTab(basicTab, tr("IP & Protocol"));

    // --- Sub-tab 2: Advanced (Users, MAC, TCP State, Simulation) ---
    auto *advTab = new QWidget();
    auto *advForm = new QFormLayout(advTab);

    auto *srcUserEdit = new QLineEdit(current.srcUsername);
    srcUserEdit->setPlaceholderText(tr("Optional source VPN user name"));
    auto *dstUserEdit = new QLineEdit(current.destUsername);
    dstUserEdit->setPlaceholderText(tr("Optional destination VPN user name"));

    auto *checkSrcMac = new QCheckBox(tr("Filter by Source MAC Address"));
    checkSrcMac->setChecked(current.checkSrcMac);
    auto *srcMacEdit = new QLineEdit(current.srcMacAddress);
    srcMacEdit->setPlaceholderText("XX:XX:XX:XX:XX:XX");
    auto *srcMacMaskEdit = new QLineEdit(current.srcMacMask.isEmpty() ? QStringLiteral("FF:FF:FF:FF:FF:FF") : current.srcMacMask);

    auto *checkDstMac = new QCheckBox(tr("Filter by Destination MAC Address"));
    checkDstMac->setChecked(current.checkDstMac);
    auto *dstMacEdit = new QLineEdit(current.dstMacAddress);
    dstMacEdit->setPlaceholderText("XX:XX:XX:XX:XX:XX");
    auto *dstMacMaskEdit = new QLineEdit(current.dstMacMask.isEmpty() ? QStringLiteral("FF:FF:FF:FF:FF:FF") : current.dstMacMask);

    auto *checkTcpState = new QCheckBox(tr("Filter by TCP Connection State"));
    checkTcpState->setChecked(current.checkTcpState);
    auto *tcpEstCombo = new QComboBox();
    tcpEstCombo->addItem(tr("Unestablished TCP Packets (SYN, etc.)"), false);
    tcpEstCombo->addItem(tr("Established TCP Packets (ACK/RST)"), true);
    tcpEstCombo->setCurrentIndex(current.established ? 1 : 0);

    auto *delaySpin = new QSpinBox();
    delaySpin->setRange(0, 10000);
    delaySpin->setSuffix(tr(" ms"));
    delaySpin->setValue(static_cast<int>(current.delay));

    auto *jitterSpin = new QSpinBox();
    jitterSpin->setRange(0, 100);
    jitterSpin->setSuffix(tr(" %"));
    jitterSpin->setValue(static_cast<int>(current.jitter));

    auto *lossSpin = new QSpinBox();
    lossSpin->setRange(0, 100);
    lossSpin->setSuffix(tr(" %"));
    lossSpin->setValue(static_cast<int>(current.loss));

    auto *redirectEdit = new QLineEdit(current.redirectUrl);
    redirectEdit->setPlaceholderText(tr("Optional HTTP redirect URL for Pass rules"));

    advForm->addRow(tr("Source User:"), srcUserEdit);
    advForm->addRow(tr("Destination User:"), dstUserEdit);
    advForm->addRow(QString(), checkSrcMac);
    advForm->addRow(tr("Source MAC:"), srcMacEdit);
    advForm->addRow(tr("Source MAC Mask:"), srcMacMaskEdit);
    advForm->addRow(QString(), checkDstMac);
    advForm->addRow(tr("Destination MAC:"), dstMacEdit);
    advForm->addRow(tr("Destination MAC Mask:"), dstMacMaskEdit);
    advForm->addRow(QString(), checkTcpState);
    advForm->addRow(tr("TCP State:"), tcpEstCombo);
    advForm->addRow(tr("Packet Delay:"), delaySpin);
    advForm->addRow(tr("Packet Jitter:"), jitterSpin);
    advForm->addRow(tr("Packet Loss:"), lossSpin);
    advForm->addRow(tr("HTTP Redirect URL:"), redirectEdit);

    subTabs->addTab(advTab, tr("Users / MAC / Simulation"));
    mainLayout->addWidget(subTabs);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    mainLayout->addWidget(buttons);

    if (dlg.exec() != QDialog::Accepted)
        return;

    current.note = noteEdit->text().trimmed();
    current.active = activeCheck->isChecked();
    current.discard = actionCombo->currentData().toBool();
    current.isIPv6 = ipVerCombo->currentData().toBool();

    current.srcIpAddress = srcIpEdit->text().trimmed();
    current.srcSubnetMask = srcMaskEdit->text().trimmed();
    current.destIpAddress = dstIpEdit->text().trimmed();
    current.destSubnetMask = dstMaskEdit->text().trimmed();

    current.protocol = protoCombo->currentData().toUInt();
    current.srcPortStart = static_cast<quint32>(srcPortStartSpin->value());
    current.srcPortEnd = static_cast<quint32>(srcPortEndSpin->value());
    if (current.srcPortStart > 0 && current.srcPortEnd == 0)
        current.srcPortEnd = current.srcPortStart;

    current.destPortStart = static_cast<quint32>(dstPortStartSpin->value());
    current.destPortEnd = static_cast<quint32>(dstPortEndSpin->value());
    if (current.destPortStart > 0 && current.destPortEnd == 0)
        current.destPortEnd = current.destPortStart;

    current.srcUsername = srcUserEdit->text().trimmed();
    current.destUsername = dstUserEdit->text().trimmed();

    current.checkSrcMac = checkSrcMac->isChecked();
    current.srcMacAddress = srcMacEdit->text().trimmed();
    current.srcMacMask = srcMacMaskEdit->text().trimmed();
    current.checkDstMac = checkDstMac->isChecked();
    current.dstMacAddress = dstMacEdit->text().trimmed();
    current.dstMacMask = dstMacMaskEdit->text().trimmed();

    current.checkTcpState = checkTcpState->isChecked();
    current.established = tcpEstCombo->currentData().toBool();
    current.delay = static_cast<quint32>(delaySpin->value());
    current.jitter = static_cast<quint32>(jitterSpin->value());
    current.loss = static_cast<quint32>(lossSpin->value());
    current.redirectUrl = redirectEdit->text().trimmed();

    if (isEdit)
        m_accessList[row] = current;
    else
        m_accessList.append(current);

    rebuildAccessTable();
    updateButtonStates();
}

// --- Cascade Connections (Links) Tab Slots & Editor ---

void HubManageDialog::onCreateLink()
{
    LinkDetail initial;
    initial.hubName = m_hubName;
    openLinkEditor(false, initial);
}

void HubManageDialog::onEditLink()
{
    const int row = m_linkTable->currentRow();
    if (row < 0 || row >= m_links.size())
        return;

    m_statusLabel->showProgress(tr("Loading cascade connection settings..."));
    m_client->fetchLink(m_profile, m_hubName, m_links[row].accountName);
}

void HubManageDialog::onDeleteLink()
{
    const int row = m_linkTable->currentRow();
    if (row < 0 || row >= m_links.size())
        return;

    const QString name = m_links[row].accountName;
    if (QMessageBox::warning(this, tr("Confirm Cascade Deletion"),
                             tr("Are you sure you want to delete cascade connection \"%1\"?").arg(name),
                             QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes)
    {
        m_client->deleteLink(m_profile, m_hubName, name);
    }
}

void HubManageDialog::onSetLinkOnline()
{
    const int row = m_linkTable->currentRow();
    if (row < 0 || row >= m_links.size())
        return;

    m_client->setLinkOnline(m_profile, m_hubName, m_links[row].accountName, true);
}

void HubManageDialog::onSetLinkOffline()
{
    const int row = m_linkTable->currentRow();
    if (row < 0 || row >= m_links.size())
        return;

    m_client->setLinkOnline(m_profile, m_hubName, m_links[row].accountName, false);
}

void HubManageDialog::onCheckLinkStatus()
{
    const int row = m_linkTable->currentRow();
    if (row < 0 || row >= m_links.size())
        return;

    m_client->fetchLinkStatus(m_profile, m_hubName, m_links[row].accountName);
}

void HubManageDialog::openLinkEditor(bool isEdit, const LinkDetail &initial)
{
    QDialog dlg(this);
    dlg.setWindowTitle(isEdit ? tr("Edit Cascade Connection - %1").arg(initial.accountName)
                              : tr("New Cascade Connection"));
    dlg.resize(520, 460);

    auto *mainLayout = new QVBoxLayout(&dlg);
    auto *subTabs = new QTabWidget();

    // --- Sub-tab 1: Destination & Authentication ---
    auto *connTab = new QWidget();
    auto *connForm = new QFormLayout(connTab);

    auto *nameEdit = new QLineEdit(initial.accountName);
    nameEdit->setPlaceholderText(tr("e.g. Tokyo-Branch-Link"));
    if (isEdit)
        nameEdit->setReadOnly(true);

    auto *hostEdit = new QLineEdit(initial.hostname);
    hostEdit->setPlaceholderText(tr("vpn.example.com or 203.0.113.5"));

    auto *portSpin = new QSpinBox();
    portSpin->setRange(1, 65535);
    portSpin->setValue(static_cast<int>(initial.port > 0 ? initial.port : 443));

    auto *targetHubEdit = new QLineEdit(initial.targetHubName);
    targetHubEdit->setPlaceholderText(tr("DEFAULT"));

    auto *authCombo = new QComboBox();
    authCombo->addItem(tr("Standard Password Authentication"), 1);
    authCombo->addItem(tr("Anonymous Authentication"), 0);
    authCombo->addItem(tr("Client Certificate Authentication"), 3);
    const int aIdx = authCombo->findData(initial.authType);
    if (aIdx >= 0)
        authCombo->setCurrentIndex(aIdx);

    auto *userEdit = new QLineEdit(initial.username);
    auto *passEdit = new PasswordEdit();
    passEdit->setPlaceholderText(isEdit ? tr("(Leave blank to keep existing password)") : tr("Enter password"));

    auto *certRow = new QHBoxLayout();
    auto *loadCertBtn = new QPushButton(tr("Load Client Cert (.crt)..."));
    auto *loadKeyBtn = new QPushButton(tr("Load Private Key (.key)..."));
    auto *certStatusLabel = new QLabel(
        !initial.clientCertDer.isEmpty() ? tr("Client cert loaded.") : tr("No cert loaded."));
    certRow->addWidget(loadCertBtn);
    certRow->addWidget(loadKeyBtn);
    certRow->addWidget(certStatusLabel, 1);

    QByteArray certDer = initial.clientCertDer;
    QByteArray keyDer = initial.clientKeyDer;

    connect(loadCertBtn, &QPushButton::clicked, &dlg,
        [&]()
        {
            const QString p = QFileDialog::getOpenFileName(&dlg, tr("Select Client Certificate"), QString(),
                                                           tr("Certificates (*.crt *.cer *.pem *.der);;All Files (*)"));
            if (p.isEmpty())
                return;
            QFile f(p);
            if (f.open(QIODevice::ReadOnly))
            {
                const QByteArray raw = f.readAll();
                QSslCertificate c(raw, QSsl::Pem);
                if (c.isNull())
                    c = QSslCertificate(raw, QSsl::Der);
                if (!c.isNull())
                {
                    certDer = c.toDer();
                    certStatusLabel->setText(tr("Cert ready (Key: %1)").arg(keyDer.isEmpty() ? tr("Missing") : tr("Ready")));
                }
            }
        });

    connect(loadKeyBtn, &QPushButton::clicked, &dlg,
        [&]()
        {
            const QString p = QFileDialog::getOpenFileName(&dlg, tr("Select Private Key"), QString(),
                                                           tr("Private Keys (*.key *.pem *.der);;All Files (*)"));
            if (p.isEmpty())
                return;
            QFile f(p);
            if (f.open(QIODevice::ReadOnly))
            {
                keyDer = f.readAll();
                certStatusLabel->setText(tr("Key ready (Cert: %1)").arg(certDer.isEmpty() ? tr("Missing") : tr("Ready")));
            }
        });

    auto *onlineCheck = new QCheckBox(tr("Start Cascade Connection immediately (Online)"));
    onlineCheck->setChecked(initial.online);

    auto *checkServerCertCheck = new QCheckBox(tr("Verify Destination Server SSL Certificate"));
    checkServerCertCheck->setChecked(initial.checkServerCert);

    auto syncAuthFields = [&]()
    {
        const quint32 t = authCombo->currentData().toUInt();
        passEdit->setEnabled(t == 1);
        loadCertBtn->setEnabled(t == 3);
        loadKeyBtn->setEnabled(t == 3);
    };
    connect(authCombo, &QComboBox::currentIndexChanged, &dlg, syncAuthFields);
    syncAuthFields();

    connForm->addRow(tr("Connection Name:"), nameEdit);
    connForm->addRow(tr("Destination Host:"), hostEdit);
    connForm->addRow(tr("TCP Port:"), portSpin);
    connForm->addRow(tr("Destination Virtual HUB:"), targetHubEdit);
    connForm->addRow(tr("Auth Method:"), authCombo);
    connForm->addRow(tr("User Name:"), userEdit);
    connForm->addRow(tr("Password:"), passEdit);
    connForm->addRow(tr("Client Certificate:"), certRow);
    connForm->addRow(QString(), onlineCheck);
    connForm->addRow(QString(), checkServerCertCheck);

    subTabs->addTab(connTab, tr("Connection & Auth"));

    // --- Sub-tab 2: Advanced Tunnel & Proxy Options ---
    auto *advTab = new QWidget();
    auto *advForm = new QFormLayout(advTab);

    auto *maxConnSpin = new QSpinBox();
    maxConnSpin->setRange(1, 32);
    maxConnSpin->setValue(static_cast<int>(initial.maxConnection > 0 ? initial.maxConnection : 8));

    auto *retryIntervalSpin = new QSpinBox();
    retryIntervalSpin->setRange(1, 3600);
    retryIntervalSpin->setSuffix(tr(" sec"));
    retryIntervalSpin->setValue(static_cast<int>(initial.retryInterval > 0 ? initial.retryInterval : 15));

    auto *useEncryptCheck = new QCheckBox(tr("Encrypt VPN Session with SSL/TLS"));
    useEncryptCheck->setChecked(initial.useEncrypt);

    auto *useCompressCheck = new QCheckBox(tr("Use Data Compression"));
    useCompressCheck->setChecked(initial.useCompress);

    auto *halfConnCheck = new QCheckBox(tr("Use Half-Duplex Mode"));
    halfConnCheck->setChecked(initial.halfConnection);

    auto *noUdpCheck = new QCheckBox(tr("Disable UDP Acceleration"));
    noUdpCheck->setChecked(initial.noUdpAcceleration);

    auto *noRoutingCheck = new QCheckBox(tr("Disable Routing Tracking (no automatic gateway route adjustment)"));
    noRoutingCheck->setChecked(initial.noRoutingTracking);

    auto *disableQosCheck = new QCheckBox(tr("Disable VoIP / QoS Function"));
    disableQosCheck->setChecked(initial.disableQoS);

    auto *proxyCombo = new QComboBox();
    proxyCombo->addItem(tr("Direct TCP/IP Connection"), 0);
    proxyCombo->addItem(tr("HTTP Proxy Server"), 1);
    proxyCombo->addItem(tr("SOCKS4 Proxy Server"), 2);
    proxyCombo->addItem(tr("SOCKS5 Proxy Server"), 3);
    const int pxIdx = proxyCombo->findData(initial.proxyType);
    if (pxIdx >= 0)
        proxyCombo->setCurrentIndex(pxIdx);

    auto *proxyHostEdit = new QLineEdit(initial.proxyName);
    auto *proxyPortSpin = new QSpinBox();
    proxyPortSpin->setRange(1, 65535);
    proxyPortSpin->setValue(static_cast<int>(initial.proxyPort > 0 ? initial.proxyPort : 8080));
    auto *proxyUserEdit = new QLineEdit(initial.proxyUsername);
    auto *proxyPassEdit = new PasswordEdit();
    proxyPassEdit->setText(initial.proxyPassword);

    auto syncProxyFields = [&]()
    {
        const bool hasProxy = (proxyCombo->currentData().toUInt() != 0);
        proxyHostEdit->setEnabled(hasProxy);
        proxyPortSpin->setEnabled(hasProxy);
        proxyUserEdit->setEnabled(hasProxy);
        proxyPassEdit->setEnabled(hasProxy);
    };
    connect(proxyCombo, &QComboBox::currentIndexChanged, &dlg, syncProxyFields);
    syncProxyFields();

    advForm->addRow(tr("Max TCP Connections:"), maxConnSpin);
    advForm->addRow(tr("Reconnect Interval:"), retryIntervalSpin);
    advForm->addRow(QString(), useEncryptCheck);
    advForm->addRow(QString(), useCompressCheck);
    advForm->addRow(QString(), halfConnCheck);
    advForm->addRow(QString(), noUdpCheck);
    advForm->addRow(QString(), noRoutingCheck);
    advForm->addRow(QString(), disableQosCheck);
    advForm->addRow(tr("Proxy Type:"), proxyCombo);
    advForm->addRow(tr("Proxy Host:"), proxyHostEdit);
    advForm->addRow(tr("Proxy Port:"), proxyPortSpin);
    advForm->addRow(tr("Proxy User:"), proxyUserEdit);
    advForm->addRow(tr("Proxy Password:"), proxyPassEdit);

    subTabs->addTab(advTab, tr("Tunnel & Proxy"));
    mainLayout->addWidget(subTabs);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    mainLayout->addWidget(buttons);

    if (dlg.exec() != QDialog::Accepted)
        return;

    const QString accountName = nameEdit->text().trimmed();
    const QString hostname = hostEdit->text().trimmed();
    const QString targetHub = targetHubEdit->text().trimmed();
    if (accountName.isEmpty() || hostname.isEmpty() || targetHub.isEmpty())
    {
        QMessageBox::warning(this, tr("Input Error"),
                             tr("Connection Name, Destination Host, and Destination Virtual HUB are required."));
        return;
    }

    LinkDetail out = initial;
    out.hubName = m_hubName;
    out.accountName = accountName;
    out.online = onlineCheck->isChecked();
    out.hostname = hostname;
    out.port = static_cast<quint32>(portSpin->value());
    out.targetHubName = targetHub;
    out.authType = authCombo->currentData().toUInt();
    out.username = userEdit->text().trimmed();
    out.plainPassword = passEdit->text();
    out.updatePassword = !passEdit->text().isEmpty() || !isEdit;
    out.clientCertDer = certDer;
    out.clientKeyDer = keyDer;
    out.checkServerCert = checkServerCertCheck->isChecked();

    out.maxConnection = static_cast<quint32>(maxConnSpin->value());
    out.retryInterval = static_cast<quint32>(retryIntervalSpin->value());
    out.useEncrypt = useEncryptCheck->isChecked();
    out.useCompress = useCompressCheck->isChecked();
    out.halfConnection = halfConnCheck->isChecked();
    out.noUdpAcceleration = noUdpCheck->isChecked();
    out.noRoutingTracking = noRoutingCheck->isChecked();
    out.disableQoS = disableQosCheck->isChecked();

    out.proxyType = proxyCombo->currentData().toUInt();
    out.proxyName = proxyHostEdit->text().trimmed();
    out.proxyPort = static_cast<quint32>(proxyPortSpin->value());
    out.proxyUsername = proxyUserEdit->text().trimmed();
    out.proxyPassword = proxyPassEdit->text();

    m_client->saveLink(m_profile, isEdit, out);
}

// --- Log Settings Tab Slots ---

void HubManageDialog::onSaveHubLog()
{
    HubLogConfig cfg;
    cfg.hubName = m_hubName;
    cfg.saveSecurityLog = m_saveSecLogCheck->isChecked();
    cfg.securityLogSwitchType = static_cast<quint32>(m_secLogSwitchCombo->currentData().toInt());
    cfg.savePacketLog = m_savePktLogCheck->isChecked();
    cfg.packetLogSwitchType = static_cast<quint32>(m_pktLogSwitchCombo->currentData().toInt());
    for (int i = 0; i < 8; ++i)
    {
        cfg.packetLogConfig[i] = static_cast<quint32>(m_pktLogItemCombos[i]->currentData().toInt());
    }
    m_client->saveHubLog(m_profile, cfg);
}

// --- MAC & IP Table Slots ---

void HubManageDialog::onDeleteMacTable()
{
    if (!m_macTable->selectionModel())
        return;
    const QModelIndexList selected = m_macTable->selectionModel()->selectedRows();
    if (selected.isEmpty())
        return;

    const QString msg = (selected.size() == 1)
                            ? tr("Delete MAC address entry %1 (Session: %2)?")
                                  .arg(m_macEntries.at(selected.first().row()).macAddress,
                                       m_macEntries.at(selected.first().row()).sessionName)
                            : tr("Delete %1 selected MAC table entries?").arg(selected.size());

    if (QMessageBox::question(this, tr("Delete MAC Table Entry"), msg) != QMessageBox::Yes)
    {
        return;
    }

    for (const QModelIndex &idx : selected)
    {
        const int row = idx.row();
        if (row >= 0 && row < m_macEntries.size())
        {
            m_client->deleteMacTable(m_profile, m_hubName, m_macEntries.at(row).key);
        }
    }
}

void HubManageDialog::onDeleteIpTable()
{
    if (!m_ipTable->selectionModel())
        return;
    const QModelIndexList selected = m_ipTable->selectionModel()->selectedRows();
    if (selected.isEmpty())
        return;

    const QString msg = (selected.size() == 1)
                            ? tr("Delete IP address entry %1 (Session: %2)?")
                                  .arg(m_ipEntries.at(selected.first().row()).ipAddress,
                                       m_ipEntries.at(selected.first().row()).sessionName)
                            : tr("Delete %1 selected IP table entries?").arg(selected.size());

    if (QMessageBox::question(this, tr("Delete IP Table Entry"), msg) != QMessageBox::Yes)
    {
        return;
    }

    for (const QModelIndex &idx : selected)
    {
        const int row = idx.row();
        if (row >= 0 && row < m_ipEntries.size())
        {
            m_client->deleteIpTable(m_profile, m_hubName, m_ipEntries.at(row).key);
        }
    }
}

// --- Virtual HUB Extended & Admin Options Dialog ---

void HubManageDialog::onEditHubExtOptions()
{
    openHubOptionsDialog(false);
}

void HubManageDialog::onEditHubAdminOptions()
{
    openHubOptionsDialog(true);
}

// A failed load must leave saving disabled. A failed write keeps edits for retry.
void HubManageDialog::watchEditorErrors(QDialog *dialog, const QString &operation,
                                         DialogStatus *status, const QList<QWidget *> &controls)
{
    connect(m_client, &SoftEtherRpcClient::rpcError, dialog,
        [this, operation, status, controls](const RpcFailure &failure) {
            if (failure.profileId != m_profile.id || failure.hub != m_hubName)
                return;
            if (failure.method == "Get" + operation)
                status->showMessage(tr("Load failed. Close and reopen to retry."));
            else if (failure.method == "Set" + operation)
            {
                for (auto *control : controls)
                    control->setEnabled(true);
                status->showMessage(tr("Save failed. Your changes are still here."));
            }
        });
}

void HubManageDialog::openHubOptionsDialog(bool isAdminOptions)
{
    auto *dlg = new QDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setWindowTitle(isAdminOptions
                            ? tr("Virtual HUB Admin Options - %1").arg(m_hubName)
                            : tr("Virtual HUB Extended Options - %1").arg(m_hubName));
    dlg->resize(820, 540);

    auto *layout = new QVBoxLayout(dlg);

    auto *descLabel = new QLabel(
        isAdminOptions
            ? tr("Configure permissions and limits applied when a user logs in with Virtual HUB Administrator privileges.")
            : tr("Configure advanced low-level Virtual HUB behavioral parameters. Modify with caution."),
        dlg);
    descLabel->setWordWrap(true);
    layout->addWidget(descLabel);

    auto *filterRow = new QHBoxLayout();
    filterRow->addWidget(new QLabel(tr("Filter:"), dlg));
    auto *filterEdit = new QLineEdit(dlg);
    filterEdit->setPlaceholderText(tr("Search by option name or description..."));
    filterEdit->setClearButtonEnabled(true);
    filterRow->addWidget(filterEdit, 1);
    layout->addLayout(filterRow);

    auto *table = new QTableWidget(0, 3, dlg);
    table->setHorizontalHeaderLabels({tr("Option Name"), tr("Value"), tr("Description")});
    table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->verticalHeader()->setVisible(false);
    layout->addWidget(table, 1);

    auto *bottomRow = new QHBoxLayout();
    auto *statusLbl = new DialogStatus(dlg);
    statusLbl->showProgress(tr("Loading options..."));
    bottomRow->addWidget(statusLbl, 1);

    auto *saveBtn = new QPushButton(tr("Save"), dlg);
    saveBtn->setEnabled(false);
    auto *cancelBtn = new QPushButton(tr("Cancel"), dlg);
    bottomRow->addWidget(saveBtn);
    bottomRow->addWidget(cancelBtn);
    layout->addLayout(bottomRow);

    watchEditorErrors(dlg, isAdminOptions ? "HubAdminOptions" : "HubExtOptions",
                      statusLbl, {table, saveBtn});
    auto itemsPtr = std::make_shared<QList<HubAdminOptionItem>>();

    table->setWordWrap(true);
    table->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    table->verticalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    connect(table->horizontalHeader(), &QHeaderView::sectionResized, table,
        [table](int column, int, int) {
            if (column == 2)
                table->resizeRowsToContents();
        }, Qt::QueuedConnection);

    auto populateTable = [table, itemsPtr, dlg]()
    {
        table->setRowCount(itemsPtr->size());
        for (int row = 0; row < itemsPtr->size(); ++row)
        {
            const auto &item = itemsPtr->at(row);

            auto *nameItem = new QTableWidgetItem(item.name);
            nameItem->setFlags(nameItem->flags() & ~Qt::ItemIsEditable);
            table->setItem(row, 0, nameItem);

            // Use QLineEdit with unsigned 32-bit validation (supports 0..4294967295 unlike QSpinBox's signed int limit)
            auto *valEdit = new QLineEdit(QString::number(item.value), dlg);
            valEdit->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
            valEdit->setMaximumWidth(120);
            table->setCellWidget(row, 1, valEdit);

            const QString descText = translateSoftEtherHubOption(item.name, item.description);
            auto *descItem = new QTableWidgetItem(descText);
            descItem->setFlags(descItem->flags() & ~Qt::ItemIsEditable);
            descItem->setToolTip(descText);
            table->setItem(row, 2, descItem);
        }
    };

    connect(filterEdit, &QLineEdit::textChanged, dlg,
        [table](const QString &text)
        {
            const QString q = text.trimmed();
            for (int row = 0; row < table->rowCount(); ++row)
            {
                const QString name = table->item(row, 0) ? table->item(row, 0)->text() : QString();
                const QString desc = table->item(row, 2) ? table->item(row, 2)->text() : QString();
                const bool match = q.isEmpty() ||
                                   name.contains(q, Qt::CaseInsensitive) ||
                                   desc.contains(q, Qt::CaseInsensitive);
                table->setRowHidden(row, !match);
            }
        });

    auto onOptionsLoaded = [this, statusLbl, saveBtn, itemsPtr, populateTable](
                               const QString &profileId,
                               const QString &hub,
                               const QList<HubAdminOptionItem> &items)
    {
        if (profileId != m_profile.id || hub != m_hubName)
            return;

        *itemsPtr = items;
        populateTable();
        saveBtn->setEnabled(true);
        statusLbl->clear();
    };

    if (isAdminOptions)
    {
        connect(m_client, &SoftEtherRpcClient::hubAdminOptionsReceived, dlg, onOptionsLoaded);
        connect(m_client, &SoftEtherRpcClient::hubAdminOptionsSaved, dlg,
            [this, dlg](const QString &profileId, const QString &hub)
            {
                if (profileId != m_profile.id || hub != m_hubName)
                    return;
                m_statusLabel->showMessage(tr("Virtual HUB Admin Options saved."), m_saveHubPropsBtn);
                dlg->accept();
            });
    }
    else
    {
        connect(m_client, &SoftEtherRpcClient::hubExtOptionsReceived, dlg, onOptionsLoaded);
        connect(m_client, &SoftEtherRpcClient::hubExtOptionsSaved, dlg,
            [this, dlg](const QString &profileId, const QString &hub)
            {
                if (profileId != m_profile.id || hub != m_hubName)
                    return;
                m_statusLabel->showMessage(tr("Virtual HUB Extended Options saved."), m_saveHubPropsBtn);
                dlg->accept();
            });
    }

    connect(saveBtn, &QPushButton::clicked, dlg,
        [this, dlg, table, itemsPtr, statusLbl, saveBtn, isAdminOptions]()
        {
            QList<HubAdminOptionItem> updated = *itemsPtr;
            for (int row = 0; row < updated.size(); ++row)
            {
                if (auto *valEdit = qobject_cast<QLineEdit *>(table->cellWidget(row, 1)))
                {
                    bool ok = false;
                    const quint32 val = valEdit->text().trimmed().toUInt(&ok);
                    if (!ok)
                    {
                        QMessageBox::warning(dlg, tr("Invalid Value"),
                                             tr("Option \"%1\" requires an unsigned integer (0 to 4294967295).")
                                                 .arg(updated[row].name));
                        table->setRowHidden(row, false);
                        table->selectRow(row);
                        valEdit->setFocus();
                        return;
                    }
                    updated[row].value = val;
                }
            }

            saveBtn->setEnabled(false);
            table->setEnabled(false);
            statusLbl->showProgress(tr("Saving options..."));
            if (isAdminOptions)
                m_client->saveHubAdminOptions(m_profile, m_hubName, updated);
            else
                m_client->saveHubExtOptions(m_profile, m_hubName, updated);
        });

    connect(cancelBtn, &QPushButton::clicked, dlg, &QDialog::reject);

    if (isAdminOptions)
        m_client->fetchHubAdminOptions(m_profile, m_hubName);
    else
        m_client->fetchHubExtOptions(m_profile, m_hubName);

    dlg->exec();
}

// --- Virtual HUB Login Message Dialog ---

void HubManageDialog::onEditHubMsg()
{
    auto *dlg = new QDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setWindowTitle(tr("Client Login Message - %1").arg(m_hubName));
    dlg->resize(540, 340);

    auto *layout = new QVBoxLayout(dlg);

    auto *descLabel = new QLabel(
        tr("Enter a message to display on client computers when users connect to Virtual HUB \"%1\". "
           "Leave empty to disable the login message.")
            .arg(m_hubName),
        dlg);
    descLabel->setWordWrap(true);
    layout->addWidget(descLabel);

    auto *msgEdit = new QPlainTextEdit(dlg);
    msgEdit->setPlaceholderText(tr("Welcome to VPN... (Leave blank for no message)"));
    msgEdit->setEnabled(false);
    layout->addWidget(msgEdit, 1);

    auto *bottomRow = new QHBoxLayout();
    auto *statusLbl = new DialogStatus(dlg);
    statusLbl->showProgress(tr("Loading message..."));
    bottomRow->addWidget(statusLbl, 1);

    auto *clearBtn = new QPushButton(tr("Clear"), dlg);
    clearBtn->setEnabled(false);
    auto *saveBtn = new QPushButton(tr("Save"), dlg);
    saveBtn->setEnabled(false);
    auto *cancelBtn = new QPushButton(tr("Cancel"), dlg);

    bottomRow->addWidget(clearBtn);
    bottomRow->addWidget(saveBtn);
    bottomRow->addWidget(cancelBtn);
    layout->addLayout(bottomRow);

    watchEditorErrors(dlg, "HubMsg", statusLbl, {msgEdit, clearBtn, saveBtn});
    connect(m_client, &SoftEtherRpcClient::hubMsgReceived, dlg,
        [this, msgEdit, clearBtn, saveBtn, statusLbl](const QString &profileId,
                                                      const QString &hub,
                                                      const QString &message)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;

            msgEdit->setPlainText(message);
            msgEdit->setEnabled(true);
            clearBtn->setEnabled(true);
            saveBtn->setEnabled(true);
            statusLbl->clear();
        });

    connect(m_client, &SoftEtherRpcClient::hubMsgSaved, dlg,
        [this, dlg](const QString &profileId, const QString &hub)
        {
            if (profileId != m_profile.id || hub != m_hubName)
                return;

            m_statusLabel->showMessage(tr("Virtual HUB login message saved."), m_saveHubPropsBtn);
            dlg->accept();
        });

    connect(clearBtn, &QPushButton::clicked, msgEdit, &QPlainTextEdit::clear);

    connect(saveBtn, &QPushButton::clicked, dlg,
        [this, msgEdit, clearBtn, saveBtn, statusLbl]()
        {
            msgEdit->setEnabled(false);
            clearBtn->setEnabled(false);
            saveBtn->setEnabled(false);
            statusLbl->showProgress(tr("Saving message..."));
            m_client->saveHubMsg(m_profile, m_hubName, msgEdit->toPlainText());
        });

    connect(cancelBtn, &QPushButton::clicked, dlg, &QDialog::reject);

    m_client->fetchHubMsg(m_profile, m_hubName);
    dlg->exec();
}
