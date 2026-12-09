// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QObject>
#include <QSslCertificate>
#include <functional>

#include "ServerProfile.h"
#include "SoftEtherTypes.h"

// Asynchronous JSON-RPC 2.0 client for SoftEther VPN Server (4.44+) management API.
// Authenticates via X-VPNADMIN-PASSWORD and enforces TOFU SHA-256 certificate pinning.
class SoftEtherRpcClient : public QObject
{
    Q_OBJECT

public:
    using CertVerifyCallback = std::function<bool(const ServerProfile &profile,
                                                  const QSslCertificate &cert,
                                                  const QString &sha256Fingerprint,
                                                  bool isMismatch)>;

    explicit SoftEtherRpcClient(QObject *parent = nullptr);

    void setCertVerifyCallback(CertVerifyCallback cb) { m_certVerifyCallback = std::move(cb); }

    // --- Server Information & Virtual HUB Management ---
    void fetchServerInfo(const ServerProfile &profile);
    void fetchEnumHub(const ServerProfile &profile);
    void setServerPassword(const ServerProfile &profile, const QString &newPlainPassword);
    void createHub(const ServerProfile &profile,
                   const QString &hubName,
                   const QString &hubAdminPassword,
                   bool online,
                   quint32 maxSessions = 0);
    void deleteHub(const ServerProfile &profile, const QString &hubName);
    void setHubOnline(const ServerProfile &profile, const QString &hubName, bool online);

    // --- Virtual HUB User Management ---
    void fetchEnumUser(const ServerProfile &profile, const QString &hubName);
    void fetchUser(const ServerProfile &profile, const QString &hubName, const QString &userName);
    void createUser(const ServerProfile &profile, const UserDetail &user);
    void updateUser(const ServerProfile &profile, const UserDetail &user);
    void saveUserFull(const ServerProfile &profile, bool isEdit, const UserEditRequest &req);
    void deleteUser(const ServerProfile &profile, const QString &hubName, const QString &userName);

    // --- Virtual HUB Group Management ---
    void fetchEnumGroup(const ServerProfile &profile, const QString &hubName);
    void createGroup(const ServerProfile &profile,
                     const QString &hubName,
                     const QString &name,
                     const QString &realname,
                     const QString &note);
    void updateGroup(const ServerProfile &profile,
                     const QString &hubName,
                     const QString &name,
                     const QString &realname,
                     const QString &note);
    void deleteGroup(const ServerProfile &profile, const QString &hubName, const QString &name);
    void fetchGroup(const ServerProfile &profile, const QString &hubName, const QString &name);
    void saveGroupFull(const ServerProfile &profile, bool isEdit, const GroupDetail &group);

    // --- Virtual HUB Session Management ---
    void fetchEnumSession(const ServerProfile &profile, const QString &hubName);
    void deleteSession(const ServerProfile &profile, const QString &hubName, const QString &sessionName);

    // --- Local Bridge Management (Server-level) ---
    void fetchEnumLocalBridge(const ServerProfile &profile);
    void fetchEnumEthernet(const ServerProfile &profile);
    void addLocalBridge(const ServerProfile &profile, const QString &hubName, const QString &deviceName, bool tapMode);
    void deleteLocalBridge(const ServerProfile &profile, const QString &hubName, const QString &deviceName);

    // --- VPN Protocol Settings: OpenVPN / MS-SSTP / L2TP-IPsec (Server-level) ---
    void fetchOpenVpnSstpConfig(const ServerProfile &profile);
    void saveOpenVpnSstpConfig(const ServerProfile &profile, const OpenVpnSstpConfig &config);
    void makeOpenVpnConfigFile(const ServerProfile &profile);
    void fetchIPsecServices(const ServerProfile &profile);
    void saveIPsecServices(const ServerProfile &profile, const IPsecServicesConfig &config);

    // --- TCP Listener Management (Server-level) ---
    void fetchEnumListener(const ServerProfile &profile);
    void createListener(const ServerProfile &profile, quint32 port, bool enable = true);
    void deleteListener(const ServerProfile &profile, quint32 port);
    void setListenerEnabled(const ServerProfile &profile, quint32 port, bool enable);

    // --- Server SSL Certificate & Dynamic DNS (Server-level) ---
    void fetchServerCert(const ServerProfile &profile);
    void setServerCert(const ServerProfile &profile, const QByteArray &certPemOrDer, const QByteArray &keyPemOrDer);
    void regenerateServerCert(const ServerProfile &profile, const QString &commonName);
    void fetchDDnsStatus(const ServerProfile &profile);
    void changeDDnsHostname(const ServerProfile &profile, const QString &newHostname);

    // --- Server Configuration File (vpn_server.config) ---
    void fetchConfig(const ServerProfile &profile);
    void uploadConfig(const ServerProfile &profile, const QByteArray &configData);

    // --- Virtual HUB RADIUS & Trusted Root CA Management ---
    void fetchHubRadius(const ServerProfile &profile, const QString &hubName);
    void saveHubRadius(const ServerProfile &profile, const QString &hubName, const HubRadiusConfig &cfg);
    void fetchEnumHubCa(const ServerProfile &profile, const QString &hubName);
    void addHubCa(const ServerProfile &profile, const QString &hubName, const QByteArray &certDer);
    void deleteHubCa(const ServerProfile &profile, const QString &hubName, quint32 key);

    // --- Virtual HUB SecureNAT Management ---
    void setSecureNatEnabled(const ServerProfile &profile, const QString &hubName, bool enable);
    void fetchSecureNatOption(const ServerProfile &profile, const QString &hubName);
    void fetchSecureNatStatus(const ServerProfile &profile, const QString &hubName);
    void saveSecureNatOption(const ServerProfile &profile, const QString &hubName, const SecureNatOption &opt);

    // --- Virtual HUB Properties & Source IP Access Control List ---
    void fetchHub(const ServerProfile &profile, const QString &hubName);
    void saveHub(const ServerProfile &profile, const HubProperties &props);
    void fetchAcList(const ServerProfile &profile, const QString &hubName);
    void saveAcList(const ServerProfile &profile, const QString &hubName, const QList<AcListItem> &items);

    // --- Virtual HUB Packet Filtering (Access List) ---
    void fetchEnumAccess(const ServerProfile &profile, const QString &hubName);
    void saveAccessList(const ServerProfile &profile, const QString &hubName, const QList<AccessListItem> &items);

    // --- Virtual HUB Cascade Connection (Link) Management ---
    void fetchEnumLink(const ServerProfile &profile, const QString &hubName);
    void fetchLink(const ServerProfile &profile, const QString &hubName, const QString &accountName);
    void saveLink(const ServerProfile &profile, bool isEdit, const LinkDetail &link);
    void deleteLink(const ServerProfile &profile, const QString &hubName, const QString &accountName);
    void setLinkOnline(const ServerProfile &profile, const QString &hubName, const QString &accountName, bool online);
    void fetchLinkStatus(const ServerProfile &profile, const QString &hubName, const QString &accountName);

signals:
    // --- General & Transport Signals ---
    void trustedFingerprintUpdated(const QString &profileId, const QString &newSha256);
    void rpcError(const QString &profileId, const QString &method, const QString &errorMessage);

    // --- Server & Virtual HUB Signals ---
    void serverInfoReceived(const QString &profileId, const ServerInfo &info);
    void enumHubReceived(const QString &profileId, const QList<HubSummary> &hubs);
    void serverPasswordChanged(const QString &profileId, const QString &newPassword);
    void hubOperationSucceeded(const QString &profileId, const QString &message);

    // --- User, Group & Session Signals ---
    void enumUserReceived(const QString &profileId, const QString &hubName, const QList<UserSummary> &users);
    void userDetailReceived(const QString &profileId, const UserDetail &user);
    void userOperationSucceeded(const QString &profileId, const QString &hubName, const QString &message);

    void enumGroupReceived(const QString &profileId, const QString &hubName, const QList<GroupSummary> &groups);
    void groupOperationSucceeded(const QString &profileId, const QString &hubName, const QString &message);
    void hubSubOperationSucceeded(const QString &profileId, const QString &hubName, const QString &message);

    void enumSessionReceived(const QString &profileId, const QString &hubName, const QList<SessionSummary> &sessions);
    void sessionDeleted(const QString &profileId, const QString &hubName, const QString &sessionName);

    void groupDetailReceived(const QString &profileId, const GroupDetail &group);

    // --- Local Bridge Signals ---
    void enumLocalBridgeReceived(const QString &profileId, const QList<LocalBridgeInfo> &bridges);
    void enumEthernetReceived(const QString &profileId, const QList<EthernetDevice> &devices);
    void localBridgeOperationSucceeded(const QString &profileId, const QString &message);

    // --- Protocol & Listener Signals ---
    void openVpnSstpConfigReceived(const QString &profileId, const OpenVpnSstpConfig &config);
    void openVpnSstpConfigSaved(const QString &profileId);
    void openVpnConfigZipReady(const QString &profileId, const QByteArray &zipData);

    void ipsecServicesReceived(const QString &profileId, const IPsecServicesConfig &config);
    void ipsecServicesSaved(const QString &profileId);

    void enumListenerReceived(const QString &profileId, const QList<ListenerInfo> &listeners);
    void listenerOperationSucceeded(const QString &profileId, const QString &message);

    // --- Certificate, DDNS & Config File Signals ---
    void serverCertReceived(const QString &profileId, const ServerCertInfo &certInfo);
    void serverCertUpdated(const QString &profileId, const QString &message);

    void ddnsStatusReceived(const QString &profileId, const DDnsStatusInfo &status);
    void ddnsNotSupported(const QString &profileId);
    void ddnsHostnameChanged(const QString &profileId, const QString &message);

    void configFileReceived(const QString &profileId, const QString &fileName, const QByteArray &fileData);
    void configFileUploaded(const QString &profileId);

    // --- RADIUS & Trusted Root CA Signals ---
    void hubRadiusReceived(const QString &profileId, const QString &hubName, const HubRadiusConfig &cfg);
    void hubRadiusSaved(const QString &profileId, const QString &hubName);

    void enumHubCaReceived(const QString &profileId, const QString &hubName, const QList<HubCaSummary> &caList);
    void hubCaNotSupported(const QString &profileId, const QString &hubName);
    void hubCaOperationSucceeded(const QString &profileId, const QString &hubName, const QString &message);

    // --- SecureNAT Signals ---
    void secureNatOptionReceived(const QString &profileId, const QString &hubName, const SecureNatOption &opt);
    void secureNatStatusChanged(const QString &profileId, const QString &hubName, bool enabled, const QString &modeSummary);
    void secureNatNotSupported(const QString &profileId, const QString &hubName);
    void secureNatOperationSucceeded(const QString &profileId, const QString &hubName, const QString &message);

    // --- Virtual HUB Properties & Source IP ACL Signals ---
    void hubPropertiesReceived(const QString &profileId, const QString &hubName, const HubProperties &props);
    void hubPropertiesSaved(const QString &profileId, const QString &hubName);
    void acListReceived(const QString &profileId, const QString &hubName, const QList<AcListItem> &items);
    void acListSaved(const QString &profileId, const QString &hubName);

    // --- Virtual HUB Packet Filtering Signals ---
    void enumAccessReceived(const QString &profileId, const QString &hubName, const QList<AccessListItem> &items);
    void accessListSaved(const QString &profileId, const QString &hubName);

    // --- Virtual HUB Cascade Connection Signals ---
    void enumLinkReceived(const QString &profileId, const QString &hubName, const QList<LinkSummary> &links);
    void linkDetailReceived(const QString &profileId, const QString &hubName, const LinkDetail &detail);
    void linkStatusReceived(const QString &profileId, const QString &hubName, const QString &accountName, const QString &statusSummary);
    void linkOperationSucceeded(const QString &profileId, const QString &hubName, const QString &message);

private:
    void callRpc(const ServerProfile &profile,
                 const QString &method,
                 const QJsonObject &params,
                 std::function<void(const QJsonObject &result)> onSuccess,
                 std::function<bool(int code, const QString &message)> onError = nullptr);

    static QString formatSha256(const QSslCertificate &cert);

    QNetworkAccessManager *m_nam = nullptr;
    CertVerifyCallback m_certVerifyCallback;
    int m_nextId = 1;
};
