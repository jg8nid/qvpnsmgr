// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include "ServerProfile.h"
#include "SoftEtherTypes.h"

#include <functional>
#include <optional>
#include <utility>

#include <QHash>
#include <QJsonObject>
#include <QObject>
#include <QSslCertificate>
#include <QString>

// Only routing metadata crosses the UI boundary. Never retain the request payload.
struct RpcFailure
{
    QString profileId;
    QString method;
    QString hub;
    QString message;
    std::optional<int> code; // SoftEther code, absent for transport or malformed replies
};

// Asynchronous JSON-RPC 2.0 client for SoftEther VPN Server (4.44+) management API.
// Authenticates via X-VPNADMIN-PASSWORD and verifies TLS certificates using TOFU SHA-256 pinning.
class SoftEtherRpcClient : public QObject
{
    Q_OBJECT

public:
    using CertVerifyCallback = std::function<bool(const ServerProfile &profile,
                                                  const QSslCertificate &cert,
                                                  const QString &sha256Fingerprint,
                                                  bool certificateChanged,
                                                  bool hostnameMismatch)>;

    explicit SoftEtherRpcClient(QObject *parent = nullptr);

    void setCertVerifyCallback(CertVerifyCallback cb) { m_certVerifyCallback = std::move(cb); }
    void closeConnection(const QString &profileId);

    // --- Server Information & Virtual HUB Management ---
    void fetchCapabilities(const ServerProfile &profile, quint32 version);
    void fetchServerInfo(const ServerProfile &profile, bool initialConnection = false);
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
    void saveUserFull(const ServerProfile &profile, bool isEdit, const UserEditRequest &req);
    void deleteUser(const ServerProfile &profile, const QString &hubName, const QString &userName);

    // --- Virtual HUB Group Management ---
    void fetchEnumGroup(const ServerProfile &profile, const QString &hubName);
    void fetchGroup(const ServerProfile &profile, const QString &hubName, const QString &name);
    void saveGroupFull(const ServerProfile &profile, bool isEdit, const GroupDetail &group);
    void deleteGroup(const ServerProfile &profile, const QString &hubName, const QString &name);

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

    // --- TCP Listener & Special Listener Management (Server-level) ---
    void fetchEnumListener(const ServerProfile &profile);
    void createListener(const ServerProfile &profile, quint32 port, bool enable = true);
    void deleteListener(const ServerProfile &profile, quint32 port);
    void setListenerEnabled(const ServerProfile &profile, quint32 port, bool enable);
    void fetchSpecialListener(const ServerProfile &profile);
    void saveSpecialListener(const ServerProfile &profile, const SpecialListenerInfo &info);

    // --- Server Cipher, SSL Certificate & Dynamic DNS (Server-level) ---
    void fetchServerCipher(const ServerProfile &profile);
    void saveServerCipher(const ServerProfile &profile, const QString &cipherString);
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
    void fetchCrlList(const ServerProfile &profile, const QString &hub);
    void fetchCrl(const ServerProfile &profile, const QString &hub, quint32 key);
    void saveCrl(const ServerProfile &profile, const QString &hub, const CrlEntry &entry,
                 std::optional<quint32> key = std::nullopt);
    void deleteCrl(const ServerProfile &profile, const QString &hub, quint32 key);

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

    // --- Virtual Layer 3 Switch Management (Server-level) ---
    void fetchEnumL3Switch(const ServerProfile &profile);
    void addL3Switch(const ServerProfile &profile, const QString &name);
    void deleteL3Switch(const ServerProfile &profile, const QString &name);
    void startL3Switch(const ServerProfile &profile, const QString &name);
    void stopL3Switch(const ServerProfile &profile, const QString &name);

    void fetchEnumL3If(const ServerProfile &profile, const QString &switchName);
    void addL3If(const ServerProfile &profile, const L3IfInfo &iface);
    void deleteL3If(const ServerProfile &profile, const QString &switchName, const QString &hubName);

    void fetchEnumL3Table(const ServerProfile &profile, const QString &switchName);
    void addL3Table(const ServerProfile &profile, const L3TableEntry &entry);
    void deleteL3Table(const ServerProfile &profile, const L3TableEntry &entry);

    // --- Clustering / Farm Management (Server-level) ---
    void fetchFarmSetting(const ServerProfile &profile);
    void saveFarmSetting(const ServerProfile &profile, const FarmSetting &setting);
    void fetchEnumFarmMember(const ServerProfile &profile);
    void fetchFarmConnectionStatus(const ServerProfile &profile);

    // --- Server Syslog & Virtual HUB Log Settings ---
    void fetchSysLog(const ServerProfile &profile);
    void saveSysLog(const ServerProfile &profile, const SysLogConfig &cfg);
    void fetchHubLog(const ServerProfile &profile, const QString &hubName);
    void saveHubLog(const ServerProfile &profile, const HubLogConfig &cfg);

    // --- Virtual HUB MAC & IP Table Management ---
    void fetchEnumMacTable(const ServerProfile &profile, const QString &hubName);
    void deleteMacTable(const ServerProfile &profile, const QString &hubName, quint32 key);
    void fetchEnumIpTable(const ServerProfile &profile, const QString &hubName);
    void deleteIpTable(const ServerProfile &profile, const QString &hubName, quint32 key);

    // --- SecureNAT NAT & DHCP Tables ---
    void fetchEnumNat(const ServerProfile &profile, const QString &hubName);
    void fetchEnumDhcp(const ServerProfile &profile, const QString &hubName);

    // --- Detailed Status (Session / HUB / Server) ---
    void fetchSessionStatus(const ServerProfile &profile, const QString &hubName, const QString &sessionName);
    void fetchHubStatus(const ServerProfile &profile, const QString &hubName);
    void fetchServerStatus(const ServerProfile &profile);

    // --- Log File Browser & Download ---
    void fetchEnumLogFile(const ServerProfile &profile);
    void readLogFile(const ServerProfile &profile, const QString &serverName, const QString &filePath, quint32 offset);

    // --- Virtual HUB Options, Login Message & VPN Azure ---
    void fetchHubExtOptions(const ServerProfile &profile, const QString &hubName);
    void saveHubExtOptions(const ServerProfile &profile, const QString &hubName, const QList<HubAdminOptionItem> &items);
    void fetchHubAdminOptions(const ServerProfile &profile, const QString &hubName);
    void saveHubAdminOptions(const ServerProfile &profile, const QString &hubName, const QList<HubAdminOptionItem> &items);
    void fetchHubMsg(const ServerProfile &profile, const QString &hubName);
    void saveHubMsg(const ServerProfile &profile, const QString &hubName, const QString &message);
    void fetchAzureStatus(const ServerProfile &profile);
    void saveAzureStatus(const ServerProfile &profile, bool enabled);

signals:
    // --- General & Transport Signals ---
    void trustedFingerprintUpdated(const QString &profileId, const QString &newSha256);
    void rpcError(const RpcFailure &failure);

    // --- Server & Virtual HUB Signals ---
    void capabilitiesReceived(const QString &profileId, const ServerCapabilities &caps);
    void serverInfoReceived(const QString &profileId, const ServerInfo &info);
    void enumHubReceived(const QString &profileId, const QList<HubSummary> &hubs);
    void serverPasswordRequired(const QString &profileId);
    void serverPasswordChanged(const QString &profileId, const QString &newPassword);
    void hubOperationSucceeded(const QString &profileId, const QString &message);

    // --- User, Group & Session Signals ---
    void enumUserReceived(const QString &profileId, const QString &hubName, const QList<UserSummary> &users);
    void userDetailReceived(const QString &profileId, const UserDetail &user);
    void userOperationSucceeded(const QString &profileId, const QString &hubName, const QString &message);

    void enumGroupReceived(const QString &profileId, const QString &hubName, const QList<GroupSummary> &groups);
    void groupDetailReceived(const QString &profileId, const GroupDetail &group);
    void groupOperationSucceeded(const QString &profileId, const QString &hubName, const QString &message);
    void hubSubOperationSucceeded(const QString &profileId, const QString &hubName, const QString &message);

    void enumSessionReceived(const QString &profileId, const QString &hubName, const QList<SessionSummary> &sessions);
    void sessionDeleted(const QString &profileId, const QString &hubName, const QString &sessionName);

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
    void specialListenerReceived(const QString &profileId, const SpecialListenerInfo &info);
    void specialListenerSaved(const QString &profileId);

    // --- Server Cipher, Certificate, DDNS & Config File Signals ---
    void serverCipherReceived(const QString &profileId, const QString &cipherString);
    void serverCipherSaved(const QString &profileId);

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

    void crlListReceived(const QString &profileId, const QString &hub, const QList<CrlSummary> &entries);
    void crlReceived(const QString &profileId, const QString &hub, quint32 key, const CrlEntry &entry);
    void crlChanged(const QString &profileId, const QString &hub);

    void enumHubCaReceived(const QString &profileId, const QString &hubName, const QList<HubCaSummary> &caList);
    void hubCaNotSupported(const QString &profileId, const QString &hubName);
    void hubCaOperationSucceeded(const QString &profileId, const QString &hubName, const QString &message);

    // --- SecureNAT Signals ---
    void secureNatOptionReceived(const QString &profileId, const QString &hubName, const SecureNatOption &opt);
    void secureNatStatusChanged(const QString &profileId, const QString &hubName, bool enabled, const QString &modeSummary);
    void secureNatNotSupported(const QString &profileId, const QString &hubName, const QString &method);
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

    // --- Virtual Layer 3 Switch Signals ---
    void enumL3SwitchReceived(const QString &profileId, const QList<L3SwitchSummary> &switches);
    void l3SwitchOperationSucceeded(const QString &profileId, const QString &message);
    void enumL3IfReceived(const QString &profileId, const QString &switchName, const QList<L3IfInfo> &interfaces);
    void l3IfOperationSucceeded(const QString &profileId, const QString &switchName, const QString &message);
    void enumL3TableReceived(const QString &profileId, const QString &switchName, const QList<L3TableEntry> &tables);
    void l3TableOperationSucceeded(const QString &profileId, const QString &switchName, const QString &message);

    // --- Clustering / Farm Signals ---
    void farmSettingReceived(const QString &profileId, const FarmSetting &setting);
    void farmSettingSaved(const QString &profileId);
    void enumFarmMemberReceived(const QString &profileId, const QList<FarmMemberInfo> &members);
    void farmConnectionStatusReceived(const QString &profileId, const FarmConnectionStatus &status);

    // --- Server Syslog & Virtual HUB Log Signals ---
    void sysLogReceived(const QString &profileId, const SysLogConfig &cfg);
    void sysLogSaved(const QString &profileId);
    void hubLogReceived(const QString &profileId, const QString &hubName, const HubLogConfig &cfg);
    void hubLogSaved(const QString &profileId, const QString &hubName);

    // --- MAC & IP Table Signals ---
    void enumMacTableReceived(const QString &profileId, const QString &hubName, const QList<MacTableEntry> &entries);
    void macTableDeleted(const QString &profileId, const QString &hubName, quint32 key);
    void enumIpTableReceived(const QString &profileId, const QString &hubName, const QList<IpTableEntry> &entries);
    void ipTableDeleted(const QString &profileId, const QString &hubName, quint32 key);

    // --- SecureNAT NAT & DHCP Table Signals ---
    void enumNatReceived(const QString &profileId, const QString &hubName, const QList<NatTableEntry> &entries);
    void enumDhcpReceived(const QString &profileId, const QString &hubName, const QList<DhcpLeaseEntry> &entries);

    // --- Detailed Status Signals ---
    void sessionStatusReceived(const QString &profileId, const SessionStatusInfo &status);
    void hubStatusReceived(const QString &profileId, const HubStatusInfo &status);
    void serverStatusReceived(const QString &profileId, const ServerStatusInfo &status);

    // --- Log File Signals ---
    void enumLogFileReceived(const QString &profileId, const QList<LogFileInfo> &files);
    void logFileChunkReceived(const QString &profileId, const QString &filePath, quint32 offset, const QByteArray &data);

    // --- Virtual HUB Options, Login Message & VPN Azure Signals ---
    void hubExtOptionsReceived(const QString &profileId, const QString &hubName, const QList<HubAdminOptionItem> &items);
    void hubExtOptionsSaved(const QString &profileId, const QString &hubName);
    void hubAdminOptionsReceived(const QString &profileId, const QString &hubName, const QList<HubAdminOptionItem> &items);
    void hubAdminOptionsSaved(const QString &profileId, const QString &hubName);
    void hubMsgReceived(const QString &profileId, const QString &hubName, const QString &message);
    void hubMsgSaved(const QString &profileId, const QString &hubName);
    void azureStatusReceived(const QString &profileId, const AzureStatusInfo &status);
    void azureStatusSaved(const QString &profileId, bool enabled);
    void azureNotSupported(const QString &profileId);

private:
    // Formats a peer certificate's SHA-256 fingerprint as uppercase colon-separated hex.
    static QString formatSha256(const QSslCertificate &cert);

    // Sends an asynchronous JSON-RPC request and handles TLS TOFU pinning and error responses.
    void callRpc(const ServerProfile &profile,
                 const QString &method,
                 const QJsonObject &params,
                 std::function<void(const QJsonObject &result)> onSuccess,
                 std::function<void()> onUnauthorized = {});
    bool handleExpectedError(const RpcFailure &failure, const QString &account);

    struct ProfileConnection;
    QHash<QString, ProfileConnection *> m_connections;
    CertVerifyCallback m_certVerifyCallback;
    int m_nextId = 1;
};
