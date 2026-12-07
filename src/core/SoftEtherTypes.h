// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include <QByteArray>
#include <QList>
#include <QString>
#include <cstdint>

// ============================================================================
// Server & Virtual HUB Structures
// ============================================================================

struct ServerInfo
{
    QString serverProductName;
    QString serverVersionString;
    QString serverBuildInfoString;
    quint32 serverVerInt   = 0;
    quint32 serverBuildInt = 0;
    QString serverHostName;
    quint32 serverType     = 0; // 0: Standalone, 1: Farm Controller, 2: Farm Member
    QString osSystemName;
    QString osProductName;
    QString osVersion;
};

struct HubSummary
{
    QString hubName;
    bool    online       = false;
    quint32 hubType      = 0; // 0: Standalone, 1: Farm Static, 2: Farm Dynamic
    quint32 numUsers     = 0;
    quint32 numGroups    = 0;
    quint32 numSessions  = 0;
    quint32 numMacTables = 0;
    quint32 numIpTables  = 0;
    quint64 lastCommTime = 0;
    quint64 createdTime  = 0;
};

// ============================================================================
// Virtual HUB User, Group & Session Structures
// ============================================================================

struct UserSummary
{
    QString name;
    QString groupName;
    QString realname;
    QString note;
    quint32 authType           = 0; // 0: Anonymous, 1: Password, 2: UserCert, 3: RootCert, 4: RADIUS, 5: NT
    quint32 numLogin           = 0;
    QString lastLoginTime;
    QString expireTime;
    quint64 recvUnicastBytes   = 0;
    quint64 sendUnicastBytes   = 0;
    quint64 recvBroadcastBytes = 0;
    quint64 sendBroadcastBytes = 0;

    quint64 totalBytes() const
    {
        return recvUnicastBytes + recvBroadcastBytes + sendUnicastBytes + sendBroadcastBytes;
    }
};

struct UserDetail
{
    QString hubName;
    QString name;
    QString groupName;
    QString realname;
    QString note;
    quint32 authType = 1; // 0: Anonymous, 1: Password
    QString plainPassword;
    QString expireTime;
};

struct UserEditRequest
{
    QString    hubName;
    QString    name;
    QString    groupName;
    QString    realname;
    QString    note;
    quint32    authType           = 1; // 0: Anonymous, 1: Password, 2: UserCert, 3: RootCert, 4: RADIUS, 5: NT
    QString    password;
    bool       updatePassword     = true;
    QByteArray userCertDer;            // DER-encoded certificate for AuthType 2
    QString    rootCertCommonName;     // Common Name restriction for AuthType 3
};

struct GroupSummary
{
    QString name;
    QString realname;
    QString note;
    quint32 numUsers           = 0;
    quint64 recvUnicastBytes   = 0;
    quint64 recvBroadcastBytes = 0;
    quint64 sendUnicastBytes   = 0;
    quint64 sendBroadcastBytes = 0;

    quint64 totalBytes() const
    {
        return recvUnicastBytes + recvBroadcastBytes + sendUnicastBytes + sendBroadcastBytes;
    }
};

struct SessionSummary
{
    QString name;
    QString username;
    QString hostname;
    QString clientIp;
    quint32 currentNumTcp    = 0;
    quint32 maxNumTcp        = 0;
    bool    bridgeMode       = false;
    bool    linkMode         = false;
    bool    secureNatMode    = false;
    quint64 recvUnicastBytes = 0;
    quint64 sendUnicastBytes = 0;

    quint64 totalBytes() const
    {
        return recvUnicastBytes + sendUnicastBytes;
    }
};

// ============================================================================
// Local Bridge Structures
// ============================================================================

struct LocalBridgeInfo
{
    QString deviceName;
    QString hubName;
    bool    online  = false;
    bool    active  = false;
    bool    tapMode = false;
};

struct EthernetDevice
{
    QString deviceName;
    QString networkConnectionName;
};

// ============================================================================
// VPN Protocol & TCP Listener Structures
// ============================================================================

struct OpenVpnSstpConfig
{
    bool    enableOpenVpn          = false;
    bool    enableSstp             = false;
    QString openVpnPortList;       // Comma-separated port list (e.g. "1194" or "1194, 443")
    bool    openVpnObfuscation     = false;
    QString openVpnObfuscationMask;
};

struct IPsecServicesConfig
{
    bool    l2tpRaw        = false;
    bool    l2tpIpsec      = false;
    bool    etherIpIpsec   = false;
    QString ipsecSecret;
    QString l2tpDefaultHub;
};

struct ListenerInfo
{
    quint32 port    = 0;
    bool    enabled = false;
    bool    error   = false;
};

// ============================================================================
// Server Certificate & Dynamic DNS Structures
// ============================================================================

struct ServerCertInfo
{
    QByteArray certDer;              // DER-encoded X.509 certificate decoded from Cert_bin
    bool       isSelfSigned = false;
};

struct DDnsStatusInfo
{
    QString currentHostName;
    QString currentFqdn;
    QString dnsSuffix;
    QString currentIPv4;
    QString currentIPv6;
    quint32 errIPv4 = 0;
    quint32 errIPv6 = 0;
    QString errStrIPv4;
    QString errStrIPv6;
};

// ============================================================================
// Virtual HUB RADIUS, Root CA & SecureNAT Structures
// ============================================================================

struct HubRadiusConfig
{
    QString radiusServerName;
    quint32 radiusPort          = 1812;
    QString radiusSecret;
    quint32 radiusRetryInterval = 500; // Milliseconds
};

struct HubCaSummary
{
    quint32 key = 0;
    QString subjectName;
    QString issuerName;
    QString expires;
};

struct SecureNatOption
{
    // Virtual Host Network Interface
    QString macAddress;                 // Formatted as XX:XX:XX:XX:XX:XX (converted to/from MacAddress_bin)
    QString ipAddress;                  // Ip_ip (e.g. "192.168.30.1")
    QString mask;                       // Mask_ip (e.g. "255.255.255.0")

    // Virtual NAT Settings
    bool    useNat             = true;  // UseNat_bool
    quint32 mtu                = 1500;  // Mtu_u32
    quint32 natTcpTimeout      = 1800;  // NatTcpTimeout_u32 (seconds)
    quint32 natUdpTimeout      = 60;    // NatUdpTimeout_u32 (seconds)
    bool    saveLog            = true;  // SaveLog_bool

    // Virtual DHCP Server Settings
    bool    useDhcp            = true;  // UseDhcp_bool
    QString dhcpLeaseIPStart;           // DhcpLeaseIPStart_ip (e.g. "192.168.30.10")
    QString dhcpLeaseIPEnd;             // DhcpLeaseIPEnd_ip (e.g. "192.168.30.200")
    QString dhcpSubnetMask;             // DhcpSubnetMask_ip (e.g. "255.255.255.0")
    quint32 dhcpExpireTimeSpan = 7200;  // DhcpExpireTimeSpan_u32 (seconds)
    QString dhcpGatewayAddress;         // DhcpGatewayAddress_ip
    QString dhcpDnsServerAddress;       // DhcpDnsServerAddress_ip
    QString dhcpDnsServerAddress2;      // DhcpDnsServerAddress2_ip
    QString dhcpDomainName;             // DhcpDomainName_str
    QString dhcpPushRoutes;             // DhcpPushRoutes_str (e.g. "192.168.10.0/255.255.255.0/192.168.30.1")
    bool    applyDhcpPushRoutes = false; // ApplyDhcpPushRoutes_bool
};
