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
    quint32 serverVerInt = 0;
    quint32 serverBuildInt = 0;
    QString serverHostName;
    quint32 serverType = 0; // 0: Standalone, 1: Farm Controller, 2: Farm Member
    QString osSystemName;
    QString osProductName;
    QString osVersion;
};

struct HubSummary
{
    QString hubName;
    bool online = false;
    quint32 hubType = 0; // 0: Standalone, 1: Farm Static, 2: Farm Dynamic
    quint32 numUsers = 0;
    quint32 numGroups = 0;
    quint32 numSessions = 0;
    quint32 numMacTables = 0;
    quint32 numIpTables = 0;
    quint64 lastCommTime = 0;
    quint64 createdTime = 0;
};

// ============================================================================
// Security Policy Structure (Shared by Users, Groups, and Cascade Links)
// ============================================================================

struct SecurityPolicy
{
    bool usePolicy = false; // UsePolicy_bool

    // Access & Authentication
    bool access = true;          // policy:Access_bool
    bool ver3 = true;            // policy:Ver3_bool
    bool fixPassword = false;    // policy:FixPassword_bool
    bool noSavePassword = false; // policy:NoSavePassword_bool

    // Connections, Multi-Login, Timeouts & Bandwidth
    quint32 multiLogins = 0;    // policy:MultiLogins_u32 (0 = unlimited)
    quint32 maxConnection = 32; // policy:MaxConnection_u32
    quint32 timeOut = 20;       // policy:TimeOut_u32 (seconds)
    quint32 autoDisconnect = 0; // policy:AutoDisconnect_u32 (seconds, 0 = disabled)
    quint32 maxUpload = 0;      // policy:MaxUpload_u32 (bps, 0 = unlimited)
    quint32 maxDownload = 0;    // policy:MaxDownload_u32 (bps, 0 = unlimited)

    // DHCP, IP & MAC Filtering
    bool dhcpFilter = false;     // policy:DHCPFilter_bool
    bool dhcpForce = false;      // policy:DHCPForce_bool
    bool dhcpNoServer = false;   // policy:DHCPNoServer_bool
    bool dhcpV6Filter = false;   // policy:DHCPv6Filter_bool
    bool dhcpV6NoServer = false; // policy:DHCPv6NoServer_bool
    bool checkIp = false;        // policy:CheckIP_bool
    bool checkIpv6 = false;      // policy:CheckIPv6_bool
    bool checkMac = false;       // policy:CheckMac_bool
    bool arpDhcpOnly = false;    // policy:ArpDhcpOnly_bool

    // Address Limits, Bridging, Routing, Privacy & VLAN
    quint32 maxIp = 0;               // policy:MaxIP_u32 (0 = unlimited)
    quint32 maxIpv6 = 0;             // policy:MaxIPv6_u32 (0 = unlimited)
    quint32 maxMac = 0;              // policy:MaxMac_u32 (0 = unlimited)
    bool noBridge = false;           // policy:NoBridge_bool
    bool noRouting = false;          // policy:NoRouting_bool
    bool noRoutingV6 = false;        // policy:NoRoutingV6_bool
    bool noServer = false;           // policy:NoServer_bool
    bool noServerV6 = false;         // policy:NoServerV6_bool
    bool privacyFilter = false;      // policy:PrivacyFilter_bool
    bool monitorPort = false;        // policy:MonitorPort_bool
    bool noBroadcastLimiter = false; // policy:NoBroadcastLimiter_bool
    bool noQoS = false;              // policy:NoQoS_bool
    quint32 vlanId = 0;              // policy:VLanId_u32 (0 = disabled)

    // Protocol & IPv6 RA Filtering
    bool filterIpv4 = false;                      // policy:FilterIPv4_bool
    bool filterIpv6 = false;                      // policy:FilterIPv6_bool
    bool filterNonIp = false;                     // policy:FilterNonIP_bool
    bool raFilter = false;                        // policy:RAFilter_bool
    bool rsAndRaFilter = false;                   // policy:RSandRAFilter_bool
    bool noIpv6DefaultRouterInRa = false;         // policy:NoIPv6DefaultRouterInRA_bool
    bool noIpv6DefaultRouterInRaWhenIpv6 = false; // policy:NoIPv6DefaultRouterInRAWhenIPv6_bool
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
    quint32 authType = 0; // 0: Anonymous, 1: Password, 2: UserCert, 3: RootCert, 4: RADIUS, 5: NT
    quint32 numLogin = 0;
    QString lastLoginTime;
    QString expireTime;
    quint64 recvUnicastBytes = 0;
    quint64 sendUnicastBytes = 0;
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
    quint32 authType = 1; // 0: Anonymous, 1: Password, 2: UserCert, 3: RootCert, 4: RADIUS, 5: NT
    QString plainPassword;
    QByteArray hashedKey;      // HashedKey_bin (preserved when password is unchanged)
    QByteArray ntLmSecureHash; // NtLmSecureHash_bin (preserved when password is unchanged)
    QByteArray userCertDer;    // UserX_bin (preserved when certificate is unchanged)
    QString expireTime;        // ISO-8601 UTC string ("1970-01-01T00:00:00.000Z" = never expires)
    QString rootCertCommonName;
    SecurityPolicy policy;
};

struct UserEditRequest
{
    QString hubName;
    QString name;
    QString groupName;
    QString realname;
    QString note;
    quint32 authType = 1;
    QString password;
    bool updatePassword = true;
    QByteArray existingHashedKey;      // Preserved from GetUser when !updatePassword
    QByteArray existingNtLmSecureHash; // Preserved from GetUser when !updatePassword
    QByteArray userCertDer;            // New or existing DER-encoded certificate for AuthType 2
    QString rootCertCommonName;        // Common Name restriction for AuthType 3
    QString expireTime;
    SecurityPolicy policy;
};

struct GroupDetail
{
    QString hubName;
    QString name;
    QString realname;
    QString note;
    SecurityPolicy policy;
};

struct GroupSummary
{
    QString name;
    QString realname;
    QString note;
    quint32 numUsers = 0;
    quint64 recvUnicastBytes = 0;
    quint64 recvBroadcastBytes = 0;
    quint64 sendUnicastBytes = 0;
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
    quint32 currentNumTcp = 0;
    quint32 maxNumTcp = 0;
    bool bridgeMode = false;
    bool linkMode = false;
    bool secureNatMode = false;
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
    bool online = false;
    bool active = false;
    bool tapMode = false;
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
    bool enableOpenVpn = false;
    bool enableSstp = false;
    QString openVpnPortList; // Comma-separated port list (e.g. "1194" or "1194, 443")
    bool openVpnObfuscation = false;
    QString openVpnObfuscationMask;
};

struct IPsecServicesConfig
{
    bool l2tpRaw = false;
    bool l2tpIpsec = false;
    bool etherIpIpsec = false;
    QString ipsecSecret;
    QString l2tpDefaultHub;
};

struct ListenerInfo
{
    quint32 port = 0;
    bool enabled = false;
    bool error = false;
};

// ============================================================================
// Server Certificate & Dynamic DNS Structures
// ============================================================================

struct ServerCertInfo
{
    QByteArray certDer; // DER-encoded X.509 certificate decoded from Cert_bin
    bool isSelfSigned = false;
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
    quint32 radiusPort = 1812;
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
    QString macAddress; // Formatted as XX:XX:XX:XX:XX:XX (converted to/from MacAddress_bin)
    QString ipAddress;  // Ip_ip (e.g. "192.168.30.1")
    QString mask;       // Mask_ip (e.g. "255.255.255.0")

    // Virtual NAT Settings
    bool useNat = true;           // UseNat_bool
    quint32 mtu = 1500;           // Mtu_u32
    quint32 natTcpTimeout = 1800; // NatTcpTimeout_u32 (seconds)
    quint32 natUdpTimeout = 60;   // NatUdpTimeout_u32 (seconds)
    bool saveLog = true;          // SaveLog_bool

    // Virtual DHCP Server Settings
    bool useDhcp = true;               // UseDhcp_bool
    QString dhcpLeaseIPStart;          // DhcpLeaseIPStart_ip (e.g. "192.168.30.10")
    QString dhcpLeaseIPEnd;            // DhcpLeaseIPEnd_ip (e.g. "192.168.30.200")
    QString dhcpSubnetMask;            // DhcpSubnetMask_ip (e.g. "255.255.255.0")
    quint32 dhcpExpireTimeSpan = 7200; // DhcpExpireTimeSpan_u32 (seconds)
    QString dhcpGatewayAddress;        // DhcpGatewayAddress_ip
    QString dhcpDnsServerAddress;      // DhcpDnsServerAddress_ip
    QString dhcpDnsServerAddress2;     // DhcpDnsServerAddress2_ip
    QString dhcpDomainName;            // DhcpDomainName_str
    QString dhcpPushRoutes;            // DhcpPushRoutes_str (e.g. "192.168.10.0/255.255.255.0/192.168.30.1")
    bool applyDhcpPushRoutes = false;  // ApplyDhcpPushRoutes_bool
};

// ============================================================================
// Virtual HUB Properties & Source IP Access Control List (ACList) Structures
// ============================================================================

struct HubProperties
{
    QString hubName;
    quint32 maxSession = 0; // 0 = unlimited
    bool noEnum = false;    // Do not enumerate this Virtual HUB to anonymous users
    bool online = true;
    quint32 hubType = 0; // 0: Standalone, 1: Farm Static, 2: Farm Dynamic
    QString adminPasswordPlainText;
    QByteArray hashedPassword; // Preserved from GetHub when password is not changed
    QByteArray securePassword; // Preserved from GetHub when password is not changed
};

struct AcListItem
{
    quint32 id = 0;
    quint32 priority = 1;
    bool deny = false;   // true: Deny, false: Allow
    bool masked = false; // true: Network with subnet mask, false: Single host IP
    QString ipAddress;   // IPv4 or IPv6 address string
    QString subnetMask;  // Subnet mask (when masked == true)
};

// ============================================================================
// Virtual HUB Packet Filtering (Access List) Structures
// ============================================================================

struct AccessListItem
{
    quint32 id = 0;
    QString note;           // Note_utf
    bool active = true;     // Active_bool
    quint32 priority = 100; // Priority_u32
    bool discard = false;   // Discard_bool (false: Pass, true: Discard)

    // IPv4 / IPv6 addresses
    bool isIPv6 = false;    // IsIPv6_bool
    QString srcIpAddress;   // SrcIpAddress_ip or IPv6 string
    QString srcSubnetMask;  // SrcSubnetMask_ip or IPv6 mask string
    QString destIpAddress;  // DestIpAddress_ip or IPv6 string
    QString destSubnetMask; // DestSubnetMask_ip or IPv6 mask string

    // Protocol & Ports
    quint32 protocol = 0;      // Protocol_u32 (0: All, 1: ICMPv4, 6: TCP, 17: UDP, 58: ICMPv6)
    quint32 srcPortStart = 0;  // SrcPortStart_u32
    quint32 srcPortEnd = 0;    // SrcPortEnd_u32
    quint32 destPortStart = 0; // DestPortStart_u32
    quint32 destPortEnd = 0;   // DestPortEnd_u32

    // Usernames
    QString srcUsername;  // SrcUsername_str
    QString destUsername; // DestUsername_str

    // MAC Addresses
    bool checkSrcMac = false; // CheckSrcMac_bool
    QString srcMacAddress;    // SrcMacAddress_bin (XX:XX:XX:XX:XX:XX)
    QString srcMacMask;       // SrcMacMask_bin (XX:XX:XX:XX:XX:XX)
    bool checkDstMac = false; // CheckDstMac_bool
    QString dstMacAddress;    // DstMacAddress_bin (XX:XX:XX:XX:XX:XX)
    QString dstMacMask;       // DstMacMask_bin (XX:XX:XX:XX:XX:XX)

    // TCP State & Simulation / Redirect
    bool checkTcpState = false; // CheckTcpState_bool
    bool established = false;   // Established_bool
    quint32 delay = 0;          // Delay_u32 (ms)
    quint32 jitter = 0;         // Jitter_u32 (%)
    quint32 loss = 0;           // Loss_u32 (%)
    QString redirectUrl;        // RedirectUrl_str
};

// ============================================================================
// Virtual HUB Cascade Connection (Link) Structures
// ============================================================================

struct LinkSummary
{
    QString accountName; // AccountName_utf
    bool online = false;
    bool connected = false;
    QString hostname;      // Hostname_str
    QString targetHubName; // HubName_str (destination Virtual HUB)
    quint32 lastError = 0; // LastError_u32
};

struct LinkDetail
{
    QString hubName;     // Local Virtual HUB name
    QString accountName; // AccountName_utf
    bool online = true;  // Online_bool

    // Destination server & options (CLIENT_OPTION)
    QString hostname;               // Hostname_str
    quint32 port = 443;             // Port_u32
    QString targetHubName;          // HubName_Ex_str
    quint32 proxyType = 0;          // 0: Direct, 1: HTTP, 2: SOCKS4, 3: SOCKS5
    QString proxyName;              // ProxyName_str
    quint32 proxyPort = 8080;       // ProxyPort_u32
    QString proxyUsername;          // ProxyUsername_str
    QString proxyPassword;          // ProxyPassword_str
    quint32 numRetry = 0xFFFFFFFFU; // NumRetry_u32 (0xFFFFFFFF = infinite)
    quint32 retryInterval = 15;     // RetryInterval_u32 (seconds)
    quint32 maxConnection = 8;      // MaxConnection_u32 (1..32)
    bool useEncrypt = true;         // UseEncrypt_bool
    bool useCompress = false;       // UseCompress_bool
    bool halfConnection = false;    // HalfConnection_bool
    bool noRoutingTracking = false; // NoRoutingTracking_bool
    bool noUdpAcceleration = false; // NoUdpAcceleration_bool
    bool disableQoS = false;        // DisableQoS_bool

    // Authentication (CLIENT_AUTH)
    quint32 authType = 1;  // 0: Anonymous, 1: Password, 3: Client Certificate
    QString username;      // Username_str
    QString plainPassword; // PlainPassword_str (sent when creating or updating password)
    bool updatePassword = true;
    QByteArray clientCertDer;     // ClientX_bin
    QByteArray clientKeyDer;      // ClientK_bin
    bool checkServerCert = false; // CheckServerCert_bool
    QByteArray serverCertDer;     // ServerCert_bin
};

// ============================================================================
// Virtual Layer 3 Switch Structures
// ============================================================================

struct L3SwitchSummary
{
    QString name;        // Name_str
    bool active = false; // Active_bool
    bool online = false; // Online_bool
    quint32 numInterfaces = 0;
    quint32 numTables = 0;
};

struct L3IfInfo
{
    QString switchName; // Name_str
    QString hubName;    // HubName_str
    QString ipAddress;  // IpAddress_ip
    QString subnetMask; // SubnetMask_ip
};

struct L3TableEntry
{
    QString switchName;     // Name_str
    QString networkAddress; // NetworkAddress_ip
    QString subnetMask;     // SubnetMask_ip
    QString gatewayAddress; // GatewayAddress_ip
    quint32 metric = 1;     // Metric_u32
};

// ============================================================================
// Clustering (VPN Server Farm) Structures
// ============================================================================

struct FarmSetting
{
    quint32 serverType = 0;         // ServerType_u32 (0: Standalone, 1: Controller, 2: Member)
    QList<quint32> controllerPorts; // Ports_u32
    QString publicIp;               // PublicIp_ip (0.0.0.0 = auto)
    QString controllerName;         // ControllerName_str (Member mode)
    quint32 controllerPort = 443;   // ControllerPort_u32 (Member mode)
    QString memberPassword;         // MemberPassword_str (Member mode, plain text when setting)
    quint32 weight = 100;           // Weight_u32
    bool controllerOnly = false;    // ControllerOnly_bool
};

struct FarmMemberInfo
{
    quint32 id = 0;
    bool controller = false;
    QString connectedTime; // ConnectedTime_dt
    QString ipAddress;     // Ip_ip
    QString hostname;      // Hostname_str
    quint32 point = 0;
    quint32 numSessions = 0;
    quint32 numTcpConnections = 0;
    quint32 numHubs = 0;
    quint32 assignedClientLicense = 0;
    quint32 assignedBridgeLicense = 0;
};

struct FarmConnectionStatus
{
    QString ipAddress;            // Ip_ip
    quint32 port = 0;             // Port_u32
    bool online = false;          // Online_bool
    quint32 lastError = 0;        // LastError_u32
    QString startedTime;          // StartedTime_dt
    QString currentConnectedTime; // CurrentConnectedTime_dt
    QString firstConnectedTime;   // FirstConnectedTime_dt
    quint32 numConnected = 0;
    quint32 numTry = 0;
    quint32 numFailed = 0;
};

// ============================================================================
// Server Syslog & Virtual HUB Log Structures
// ============================================================================

struct SysLogConfig
{
    quint32 saveType = 0; // SaveType_u32 (0: None, 1: ServerLog only, 2: Server & Hub Security, 3: All incl. Packet)
    QString hostname;     // Hostname_str
    quint32 port = 514;   // Port_u32
};

struct HubLogConfig
{
    QString hubName;
    bool saveSecurityLog = true;       // SaveSecurityLog_bool
    quint32 securityLogSwitchType = 1; // SecurityLogSwitchType_u32 (0: NoSwitch, 1: Second, 2: Minute, 3: Hour, 4: Day, 5: Month)
    bool savePacketLog = false;        // SavePacketLog_bool
    quint32 packetLogSwitchType = 1;   // PacketLogSwitchType_u32
    // PacketLogConfig_u32[8]: 0:TCP Conn, 1:TCP Data, 2:DHCP, 3:UDP, 4:ICMP, 5:IP, 6:ARP, 7:Ethernet
    // Values: 0: None, 1: Header only, 2: Full packet
    quint32 packetLogConfig[8] = {1, 0, 1, 0, 0, 0, 0, 0};
};

// ============================================================================
// Virtual HUB MAC Address Table & IP Address Table Structures
// ============================================================================

struct MacTableEntry
{
    quint32 key = 0;     // Key_u32 (DeleteMacTable に渡す識別子)
    QString sessionName; // SessionName_str
    QString macAddress;  // MacAddress_bin (XX:XX:XX:XX:XX:XX 形式に整形)
    QString createdTime; // CreatedTime_dt
    QString updatedTime; // UpdatedTime_dt
    quint32 vlanId = 0;  // VlanId_u32
};

struct IpTableEntry
{
    quint32 key = 0;            // Key_u32 (DeleteIpTable に渡す識別子)
    QString sessionName;        // SessionName_str
    QString ipAddress;          // Ip_ip (IPv4 / IPv6 アドレス文字列)
    bool dhcpAllocated = false; // DhcpAllocated_bool
    QString createdTime;        // CreatedTime_dt
    QString updatedTime;        // UpdatedTime_dt
};

// ============================================================================
// SecureNAT Table Structures (EnumNat / EnumDhcp)
// ============================================================================

struct NatTableEntry
{
    quint32 id = 0;        // Id_u32
    quint32 protocol = 0;  // Protocol_u32 (0:TCP, 1:UDP, 2:ICMP, 3:IP)
    QString srcHost;       // SrcHost_ip
    quint32 srcPort = 0;   // SrcPort_u32
    QString destHost;      // DestHost_ip
    quint32 destPort = 0;  // DestPort_u32
    QString createdTime;   // CreatedTime_dt
    QString lastCommTime;  // LastCommTime_dt
    quint64 sendSize = 0;  // SendSize_u64
    quint64 recvSize = 0;  // RecvSize_u64
    quint32 tcpStatus = 0; // TcpStatus_u32
};

struct DhcpLeaseEntry
{
    quint32 id = 0;     // Id_u32
    QString leasedTime; // LeasedTime_dt
    QString expireTime; // ExpireTime_dt
    QString macAddress; // MacAddress_bin (XX:XX:XX:XX:XX:XX)
    QString ipAddress;  // IpAddress_ip
    quint32 mask = 0;   // Mask_u32
    QString hostname;   // Hostname_str
};

// ============================================================================
// Detailed Status Structures (Session / Virtual HUB / Server)
// ============================================================================

struct SessionStatusInfo
{
    QString hubName;
    QString name;                   // Name_str
    QString username;               // Username_str
    QString groupName;              // GroupName_str
    QString realUsername;           // RealUsername_str
    QString sessionKey;             // SessionKey_bin (hex)
    QString startTime;              // StartTime_dt
    QString lastCommTime;           // LastCommTime_dt
    QString cipherName;             // CipherName_str
    bool useEncrypt = false;        // UseEncrypt_bool
    bool useCompress = false;       // UseCompress_bool
    bool halfConnection = false;    // HalfConnection_bool
    bool bridgeMode = false;        // BridgeMode_bool
    bool linkMode = false;          // LinkMode_bool
    bool secureNatMode = false;     // SecureNatMode_bool
    QString clientIp;               // ClientIp_ip
    QString clientHostname;         // ClientHostName_str
    QString clientProductName;      // ClientProductName_str
    quint32 clientProductVer = 0;   // ClientProductVer_u32
    quint32 clientProductBuild = 0; // ClientProductBuild_u32
    QString serverProductName;      // ServerProductName_str
    quint32 currentNumTcp = 0;      // CurrentNumTcp_u32
    quint32 maxNumTcp = 0;          // MaxNumTcp_u32
    quint32 vlanId = 0;             // VLanId_u32
    quint64 recvUnicastBytes = 0;
    quint64 recvUnicastCount = 0;
    quint64 recvBroadcastBytes = 0;
    quint64 recvBroadcastCount = 0;
    quint64 sendUnicastBytes = 0;
    quint64 sendUnicastCount = 0;
    quint64 sendBroadcastBytes = 0;
    quint64 sendBroadcastCount = 0;
};

struct HubStatusInfo
{
    QString hubName;               // HubName_str
    bool online = false;           // Online_bool
    quint32 hubType = 0;           // HubType_u32
    quint32 numSessions = 0;       // NumSessions_u32
    quint32 numSessionsClient = 0; // NumSessionsClient_u32
    quint32 numSessionsBridge = 0; // NumSessionsBridge_u32
    quint32 numAccessLists = 0;    // NumAccessLists_u32
    quint32 numUsers = 0;          // NumUsers_u32
    quint32 numGroups = 0;         // NumGroups_u32
    quint32 numMacTables = 0;      // NumMacTables_u32
    quint32 numIpTables = 0;       // NumIpTables_u32
    quint64 recvUnicastBytes = 0;
    quint64 recvBroadcastBytes = 0;
    quint64 sendUnicastBytes = 0;
    quint64 sendBroadcastBytes = 0;
    quint32 numLogin = 0;          // NumLogin_u32
    QString lastCommTime;          // LastCommTime_dt
    QString createdTime;           // CreatedTime_dt
    QString lastLoginTime;         // LastLoginTime_dt
    bool secureNatEnabled = false; // SecureNATEnabled_bool
};

struct ServerStatusInfo
{
    quint32 serverType = 0;              // ServerType_u32
    quint32 numTcpConnections = 0;       // NumTcpConnections_u32
    quint32 numTcpConnectionsLocal = 0;  // NumTcpConnectionsLocal_u32
    quint32 numTcpConnectionsRemote = 0; // NumTcpConnectionsRemote_u32
    quint32 numHubTotal = 0;             // NumHubTotal_u32
    quint32 numHubStandalone = 0;        // NumHubStandalone_u32
    quint32 numHubStatic = 0;            // NumHubStatic_u32
    quint32 numHubDynamic = 0;           // NumHubDynamic_u32
    quint32 numSessionsTotal = 0;        // NumSessionsTotal_u32
    quint32 numSessionsLocal = 0;        // NumSessionsLocal_u32
    quint32 numSessionsRemote = 0;       // NumSessionsRemote_u32
    quint32 numMacTables = 0;            // NumMacTables_u32
    quint32 numIpTables = 0;             // NumIpTables_u32
    quint32 numUsers = 0;                // NumUsers_u32
    quint32 numGroups = 0;               // NumGroups_u32
    quint32 assignedClientLicenses = 0;  // AssignedClientLicenses_u32
    quint32 assignedBridgeLicenses = 0;  // AssignedBridgeLicenses_u32
    quint64 recvUnicastBytes = 0;
    quint64 recvBroadcastBytes = 0;
    quint64 sendUnicastBytes = 0;
    quint64 sendBroadcastBytes = 0;
    QString startTime;       // StartTime_dt
    QString currentTime;     // CurrentTime_dt
    quint64 totalMemory = 0; // TotalMemory_u64
    quint64 usedMemory = 0;  // UsedMemory_u64
    quint64 freeMemory = 0;  // FreeMemory_u64
    quint64 totalPhys = 0;   // TotalPhys_u64
    quint64 usedPhys = 0;    // UsedPhys_u64
    quint64 freePhys = 0;    // FreePhys_u64
};

// ============================================================================
// Log File Structures (EnumLogFile / ReadLogFile)
// ============================================================================

struct LogFileInfo
{
    QString filePath;     // FilePath_str
    QString serverName;   // ServerName_str
    quint32 fileSize = 0; // FileSize_u32
    QString updatedTime;  // UpdatedTime_dt
};

// ============================================================================
// Virtual HUB Extended & Admin Options (RPC_ADMIN_OPTION)
// ============================================================================

struct HubAdminOptionItem
{
    QString name;        // Name_str
    quint32 value = 0;   // Value_u32
    QString description; // Descrption_utf
};

// ============================================================================
// VPN Azure Cloud Service Status (RPC_AZURE_STATUS)
// ============================================================================

struct AzureStatusInfo
{
    bool isEnabled = false;   // IsEnabled_bool
    bool isConnected = false; // IsConnected_bool
};

// ============================================================================
// Server Cipher & Special Listener Settings
// ============================================================================

struct SpecialListenerInfo
{
    bool vpnOverIcmp = false; // VpnOverIcmpListener_bool
    bool vpnOverDns = false;  // VpnOverDnsListener_bool
};
