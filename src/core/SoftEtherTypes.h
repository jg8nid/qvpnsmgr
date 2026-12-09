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
// Security Policy Structure (Shared by Users, Groups, and Cascade Links)
// ============================================================================

struct SecurityPolicy
{
    bool    usePolicy = false; // UsePolicy_bool

    // Access & Authentication
    bool    access         = true;  // policy:Access_bool
    bool    ver3           = true;  // policy:Ver3_bool
    bool    fixPassword    = false; // policy:FixPassword_bool
    bool    noSavePassword = false; // policy:NoSavePassword_bool

    // Connections, Multi-Login, Timeouts & Bandwidth
    quint32 multiLogins    = 0;     // policy:MultiLogins_u32 (0 = unlimited)
    quint32 maxConnection  = 32;    // policy:MaxConnection_u32
    quint32 timeOut        = 20;    // policy:TimeOut_u32 (seconds)
    quint32 autoDisconnect = 0;     // policy:AutoDisconnect_u32 (seconds, 0 = disabled)
    quint32 maxUpload      = 0;     // policy:MaxUpload_u32 (bps, 0 = unlimited)
    quint32 maxDownload    = 0;     // policy:MaxDownload_u32 (bps, 0 = unlimited)

    // DHCP, IP & MAC Filtering
    bool    dhcpFilter     = false; // policy:DHCPFilter_bool
    bool    dhcpForce      = false; // policy:DHCPForce_bool
    bool    dhcpNoServer   = false; // policy:DHCPNoServer_bool
    bool    dhcpV6Filter   = false; // policy:DHCPv6Filter_bool
    bool    dhcpV6NoServer = false; // policy:DHCPv6NoServer_bool
    bool    checkIp        = false; // policy:CheckIP_bool
    bool    checkIpv6      = false; // policy:CheckIPv6_bool
    bool    checkMac       = false; // policy:CheckMac_bool
    bool    arpDhcpOnly    = false; // policy:ArpDhcpOnly_bool

    // Address Limits, Bridging, Routing, Privacy & VLAN
    quint32 maxIp               = 0;     // policy:MaxIP_u32 (0 = unlimited)
    quint32 maxIpv6             = 0;     // policy:MaxIPv6_u32 (0 = unlimited)
    quint32 maxMac              = 0;     // policy:MaxMac_u32 (0 = unlimited)
    bool    noBridge            = false; // policy:NoBridge_bool
    bool    noRouting           = false; // policy:NoRouting_bool
    bool    noRoutingV6         = false; // policy:NoRoutingV6_bool
    bool    noServer            = false; // policy:NoServer_bool
    bool    noServerV6          = false; // policy:NoServerV6_bool
    bool    privacyFilter       = false; // policy:PrivacyFilter_bool
    bool    monitorPort         = false; // policy:MonitorPort_bool
    bool    noBroadcastLimiter  = false; // policy:NoBroadcastLimiter_bool
    bool    noQoS               = false; // policy:NoQoS_bool
    quint32 vlanId              = 0;     // policy:VLanId_u32 (0 = disabled)

    // Protocol & IPv6 RA Filtering
    bool    filterIpv4                      = false; // policy:FilterIPv4_bool
    bool    filterIpv6                      = false; // policy:FilterIPv6_bool
    bool    filterNonIp                     = false; // policy:FilterNonIP_bool
    bool    raFilter                        = false; // policy:RAFilter_bool
    bool    rsAndRaFilter                   = false; // policy:RSandRAFilter_bool
    bool    noIpv6DefaultRouterInRa         = false; // policy:NoIPv6DefaultRouterInRA_bool
    bool    noIpv6DefaultRouterInRaWhenIpv6 = false; // policy:NoIPv6DefaultRouterInRAWhenIPv6_bool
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
    QString        hubName;
    QString        name;
    QString        groupName;
    QString        realname;
    QString        note;
    quint32        authType = 1; // 0: Anonymous, 1: Password, 2: UserCert, 3: RootCert, 4: RADIUS, 5: NT
    QString        plainPassword;
    QByteArray     hashedKey;          // HashedKey_bin (preserved when password is unchanged)
    QByteArray     ntLmSecureHash;     // NtLmSecureHash_bin (preserved when password is unchanged)
    QByteArray     userCertDer;        // UserX_bin (preserved when certificate is unchanged)
    QString        expireTime;         // ISO-8601 UTC string ("1970-01-01T00:00:00.000Z" = never expires)
    QString        rootCertCommonName;
    SecurityPolicy policy;
};

struct UserEditRequest
{
    QString        hubName;
    QString        name;
    QString        groupName;
    QString        realname;
    QString        note;
    quint32        authType           = 1;
    QString        password;
    bool           updatePassword     = true;
    QByteArray     existingHashedKey;      // Preserved from GetUser when !updatePassword
    QByteArray     existingNtLmSecureHash; // Preserved from GetUser when !updatePassword
    QByteArray     userCertDer;            // New or existing DER-encoded certificate for AuthType 2
    QString        rootCertCommonName;     // Common Name restriction for AuthType 3
    QString        expireTime;
    SecurityPolicy policy;
};

struct GroupDetail
{
    QString        hubName;
    QString        name;
    QString        realname;
    QString        note;
    SecurityPolicy policy;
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

// ============================================================================
// Virtual HUB Properties & Source IP Access Control List (ACList) Structures
// ============================================================================

struct HubProperties
{
    QString    hubName;
    quint32    maxSession = 0;      // 0 = unlimited
    bool       noEnum     = false;  // Do not enumerate this Virtual HUB to anonymous users
    bool       online     = true;
    quint32    hubType    = 0;      // 0: Standalone, 1: Farm Static, 2: Farm Dynamic
    QString    adminPasswordPlainText;
    QByteArray hashedPassword;      // Preserved from GetHub when password is not changed
    QByteArray securePassword;      // Preserved from GetHub when password is not changed
};

struct AcListItem
{
    quint32 id         = 0;
    quint32 priority   = 1;
    bool    deny       = false;     // true: Deny, false: Allow
    bool    masked     = false;     // true: Network with subnet mask, false: Single host IP
    QString ipAddress;              // IPv4 or IPv6 address string
    QString subnetMask;             // Subnet mask (when masked == true)
};

// ============================================================================
// Virtual HUB Packet Filtering (Access List) Structures
// ============================================================================

struct AccessListItem
{
    quint32 id       = 0;
    QString note;                       // Note_utf
    bool    active   = true;            // Active_bool
    quint32 priority = 100;             // Priority_u32
    bool    discard  = false;           // Discard_bool (false: Pass, true: Discard)

    // IPv4 / IPv6 addresses
    bool    isIPv6 = false;             // IsIPv6_bool
    QString srcIpAddress;               // SrcIpAddress_ip or IPv6 string
    QString srcSubnetMask;              // SrcSubnetMask_ip or IPv6 mask string
    QString destIpAddress;              // DestIpAddress_ip or IPv6 string
    QString destSubnetMask;             // DestSubnetMask_ip or IPv6 mask string

    // Protocol & Ports
    quint32 protocol      = 0;          // Protocol_u32 (0: All, 1: ICMPv4, 6: TCP, 17: UDP, 58: ICMPv6)
    quint32 srcPortStart  = 0;          // SrcPortStart_u32
    quint32 srcPortEnd    = 0;          // SrcPortEnd_u32
    quint32 destPortStart = 0;          // DestPortStart_u32
    quint32 destPortEnd   = 0;          // DestPortEnd_u32

    // Usernames
    QString srcUsername;                // SrcUsername_str
    QString destUsername;               // DestUsername_str

    // MAC Addresses
    bool    checkSrcMac = false;        // CheckSrcMac_bool
    QString srcMacAddress;              // SrcMacAddress_bin (XX:XX:XX:XX:XX:XX)
    QString srcMacMask;                 // SrcMacMask_bin (XX:XX:XX:XX:XX:XX)
    bool    checkDstMac = false;        // CheckDstMac_bool
    QString dstMacAddress;              // DstMacAddress_bin (XX:XX:XX:XX:XX:XX)
    QString dstMacMask;                 // DstMacMask_bin (XX:XX:XX:XX:XX:XX)

    // TCP State & Simulation / Redirect
    bool    checkTcpState = false;      // CheckTcpState_bool
    bool    established   = false;      // Established_bool
    quint32 delay         = 0;          // Delay_u32 (ms)
    quint32 jitter        = 0;          // Jitter_u32 (%)
    quint32 loss          = 0;          // Loss_u32 (%)
    QString redirectUrl;                // RedirectUrl_str
};

// ============================================================================
// Virtual HUB Cascade Connection (Link) Structures
// ============================================================================

struct LinkSummary
{
    QString accountName;    // AccountName_utf
    bool    online    = false;
    bool    connected = false;
    QString hostname;       // Hostname_str
    QString targetHubName;  // HubName_str (destination Virtual HUB)
    quint32 lastError = 0;  // LastError_u32
};

struct LinkDetail
{
    QString    hubName;                     // Local Virtual HUB name
    QString    accountName;                 // AccountName_utf
    bool       online               = true; // Online_bool

    // Destination server & options (CLIENT_OPTION)
    QString    hostname;                    // Hostname_str
    quint32    port                 = 443;  // Port_u32
    QString    targetHubName;               // HubName_Ex_str
    quint32    proxyType            = 0;    // 0: Direct, 1: HTTP, 2: SOCKS4, 3: SOCKS5
    QString    proxyName;                   // ProxyName_str
    quint32    proxyPort            = 8080; // ProxyPort_u32
    QString    proxyUsername;               // ProxyUsername_str
    QString    proxyPassword;               // ProxyPassword_str
    quint32    numRetry             = 0xFFFFFFFFU; // NumRetry_u32 (0xFFFFFFFF = infinite)
    quint32    retryInterval        = 15;   // RetryInterval_u32 (seconds)
    quint32    maxConnection        = 8;    // MaxConnection_u32 (1..32)
    bool       useEncrypt           = true; // UseEncrypt_bool
    bool       useCompress          = false;// UseCompress_bool
    bool       halfConnection       = false;// HalfConnection_bool
    bool       noRoutingTracking    = false;// NoRoutingTracking_bool
    bool       noUdpAcceleration    = false;// NoUdpAcceleration_bool
    bool       disableQoS           = false;// DisableQoS_bool

    // Authentication (CLIENT_AUTH)
    quint32    authType             = 1;    // 0: Anonymous, 1: Password, 3: Client Certificate
    QString    username;                    // Username_str
    QString    plainPassword;               // PlainPassword_str (sent when creating or updating password)
    bool       updatePassword       = true;
    QByteArray clientCertDer;               // ClientX_bin
    QByteArray clientKeyDer;                // ClientK_bin
    bool       checkServerCert      = false;// CheckServerCert_bool
    QByteArray serverCertDer;               // ServerCert_bin
};
