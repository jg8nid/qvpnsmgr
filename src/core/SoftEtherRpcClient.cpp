// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "SoftEtherRpcClient.h"

#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSslError>
#include <QUrl>

namespace
{
QString formatMacAddress(const QByteArray &bytes)
{
    if (bytes.size() != 6)
        return QString();

    QStringList parts;
    for (int i = 0; i < 6; ++i)
    {
        parts << QString("%1").arg(static_cast<quint8>(bytes[i]), 2, 16, QLatin1Char('0')).toUpper();
    }
    return parts.join(':');
}

QByteArray parseMacAddress(const QString &macStr)
{
    QString cleaned = macStr;
    cleaned.remove(':').remove('-').remove('.');
    if (cleaned.size() != 12)
        return QByteArray();

    return QByteArray::fromHex(cleaned.toLatin1());
}
} // namespace

SoftEtherRpcClient::SoftEtherRpcClient(QObject *parent)
    : QObject(parent), m_nam(new QNetworkAccessManager(this))
{
}

QString SoftEtherRpcClient::formatSha256(const QSslCertificate &cert)
{
    const QByteArray digest = cert.digest(QCryptographicHash::Sha256).toHex().toUpper();
    QStringList parts;
    for (int i = 0; i < digest.size(); i += 2)
    {
        parts << QString::fromLatin1(digest.mid(i, 2));
    }
    return parts.join(':');
}

void SoftEtherRpcClient::callRpc(const ServerProfile &profile,
                                 const QString &method,
                                 const QJsonObject &params,
                                 std::function<void(const QJsonObject &result)> onSuccess,
                                 std::function<bool(int code, const QString &message)> onError)
{
    QUrl url;
    url.setScheme("https");
    url.setHost(profile.host);
    url.setPort(profile.port);
    url.setPath("/api");

    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    req.setRawHeader("X-VPNADMIN-PASSWORD", profile.adminPassword.toUtf8());

    if (!profile.hubName.isEmpty())
    {
        req.setRawHeader("X-VPNADMIN-HUBNAME", profile.hubName.toUtf8());
    }

    QJsonObject payload;
    payload["jsonrpc"] = "2.0";
    payload["id"]      = m_nextId++;
    payload["method"]  = method;
    payload["params"]  = params;

    QNetworkReply *reply = m_nam->post(req, QJsonDocument(payload).toJson(QJsonDocument::Compact));

    // TOFU (Trust On First Use) TLS certificate fingerprint validation
    connect(reply, &QNetworkReply::sslErrors, this, [this, reply, profile](const QList<QSslError> &errors)
    {
        QSslCertificate peerCert = reply->sslConfiguration().peerCertificate();
        if (peerCert.isNull() && !errors.isEmpty())
        {
            peerCert = errors.first().certificate();
        }
        if (peerCert.isNull())
        {
            return;
        }

        const QString currentFp = formatSha256(peerCert);
        if (!profile.trustedCertSha256.isEmpty() &&
            profile.trustedCertSha256.compare(currentFp, Qt::CaseInsensitive) == 0)
        {
            reply->ignoreSslErrors();
            return;
        }

        const bool isMismatch = !profile.trustedCertSha256.isEmpty();
        if (m_certVerifyCallback && m_certVerifyCallback(profile, peerCert, currentFp, isMismatch))
        {
            emit trustedFingerprintUpdated(profile.id, currentFp);
            reply->ignoreSslErrors();
        }
    });

    const QString profileId = profile.id;
    connect(reply, &QNetworkReply::finished, this, [this, reply, profileId, method, onSuccess, onError]()
    {
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError)
        {
            emit rpcError(profileId, method, tr("HTTP/Network Error: %1").arg(reply->errorString()));
            return;
        }

        const QByteArray raw = reply->readAll();
        QJsonParseError parseErr;
        const QJsonDocument doc = QJsonDocument::fromJson(raw, &parseErr);
        if (parseErr.error != QJsonParseError::NoError || !doc.isObject())
        {
            emit rpcError(profileId, method, tr("JSON Parse Error: %1").arg(parseErr.errorString()));
            return;
        }

        const QJsonObject root = doc.object();
        if (root.contains("error") && root["error"].isObject())
        {
            const QJsonObject errObj = root["error"].toObject();
            const int code           = errObj["code"].toInt();
            const QString msg        = errObj["message"].toString();
            if (onError && onError(code, msg))
            {
                return; // Handled silently by caller
            }
            emit rpcError(profileId, method, tr("RPC Error (%1): %2").arg(code).arg(msg));
            return;
        }

        onSuccess(root["result"].toObject());
    });
}

// ============================================================================
// Server Information & Virtual HUB Management
// ============================================================================

void SoftEtherRpcClient::fetchServerInfo(const ServerProfile &profile)
{
    const QString profileId = profile.id;
    callRpc(profile, "GetServerInfo", QJsonObject{}, [this, profileId](const QJsonObject &res)
    {
        ServerInfo info;
        info.serverProductName     = res["ServerProductName_str"].toString();
        info.serverVersionString   = res["ServerVersionString_str"].toString();
        info.serverBuildInfoString = res["ServerBuildInfoString_str"].toString();
        info.serverVerInt          = static_cast<quint32>(res["ServerVerInt_u32"].toInteger());
        info.serverBuildInt        = static_cast<quint32>(res["ServerBuildInt_u32"].toInteger());
        info.serverHostName        = res["ServerHostName_str"].toString();
        info.serverType            = static_cast<quint32>(res["ServerType_u32"].toInteger());
        info.osSystemName          = res["OsSystemName_str"].toString();
        info.osProductName         = res["OsProductName_str"].toString();
        info.osVersion             = res["OsVersion_str"].toString();
        emit serverInfoReceived(profileId, info);
    });
}

void SoftEtherRpcClient::fetchEnumHub(const ServerProfile &profile)
{
    const QString profileId = profile.id;
    callRpc(profile, "EnumHub", QJsonObject{}, [this, profileId](const QJsonObject &res)
    {
        QList<HubSummary> hubs;
        const QJsonArray arr = res["HubList"].toArray();
        for (const QJsonValue &val : arr)
        {
            const QJsonObject obj = val.toObject();
            HubSummary h;
            h.hubName      = obj["HubName_str"].toString();
            h.online       = obj["Online_bool"].toBool();
            h.hubType      = static_cast<quint32>(obj["HubType_u32"].toInteger());
            h.numUsers     = static_cast<quint32>(obj["NumUsers_u32"].toInteger());
            h.numGroups    = static_cast<quint32>(obj["NumGroups_u32"].toInteger());
            h.numSessions  = static_cast<quint32>(obj["NumSessions_u32"].toInteger());
            h.numMacTables = static_cast<quint32>(obj["NumMacTables_u32"].toInteger());
            h.numIpTables  = static_cast<quint32>(obj["NumIpTables_u32"].toInteger());
            hubs.append(h);
        }
        emit enumHubReceived(profileId, hubs);
    });
}

void SoftEtherRpcClient::setServerPassword(const ServerProfile &profile, const QString &newPlainPassword)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["PlainTextPassword_str"] = newPlainPassword;

    callRpc(profile, "SetServerPassword", params, [this, profileId, newPlainPassword](const QJsonObject &)
    {
        emit serverPasswordChanged(profileId, newPlainPassword);
    });
}

void SoftEtherRpcClient::createHub(const ServerProfile &profile,
                                   const QString &hubName,
                                   const QString &hubAdminPassword,
                                   bool online,
                                   quint32 maxSessions)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"]                = hubName;
    params["AdminPasswordPlainText_str"] = hubAdminPassword;
    params["Online_bool"]                = online;
    params["HubType_u32"]                = 0; // 0: Standalone Virtual HUB
    params["MaxSession_u32"]             = static_cast<qint64>(maxSessions);

    callRpc(profile, "CreateHub", params, [this, profileId, hubName](const QJsonObject &)
    {
        emit hubOperationSucceeded(profileId, tr("Virtual HUB \"%1\" created.").arg(hubName));
    });
}

void SoftEtherRpcClient::deleteHub(const ServerProfile &profile, const QString &hubName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;

    callRpc(profile, "DeleteHub", params, [this, profileId, hubName](const QJsonObject &)
    {
        emit hubOperationSucceeded(profileId, tr("Virtual HUB \"%1\" deleted.").arg(hubName));
    });
}

void SoftEtherRpcClient::setHubOnline(const ServerProfile &profile, const QString &hubName, bool online)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;
    params["Online_bool"] = online;

    callRpc(profile, "SetHubOnline", params, [this, profileId, hubName, online](const QJsonObject &)
    {
        emit hubOperationSucceeded(
            profileId,
            online ? tr("Virtual HUB \"%1\" is now Online.").arg(hubName)
                   : tr("Virtual HUB \"%1\" is now Offline.").arg(hubName));
    });
}

// ============================================================================
// Virtual HUB User Management
// ============================================================================

void SoftEtherRpcClient::fetchEnumUser(const ServerProfile &profile, const QString &hubName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;

    callRpc(profile, "EnumUser", params, [this, profileId, hubName](const QJsonObject &res)
    {
        QList<UserSummary> users;
        const QJsonArray arr = res["UserList"].toArray();
        for (const QJsonValue &val : arr)
        {
            const QJsonObject obj = val.toObject();
            UserSummary u;
            u.name               = obj["Name_str"].toString();
            u.groupName          = obj["GroupName_str"].toString();
            u.realname           = obj["Realname_utf"].toString();
            u.note               = obj["Note_utf"].toString();
            u.authType           = static_cast<quint32>(obj["AuthType_u32"].toInteger());
            u.numLogin           = static_cast<quint32>(obj["NumLogin_u32"].toInteger());
            u.lastLoginTime      = obj["LastLoginTime_dt"].toString();
            u.expireTime         = obj["Expires_dt"].toString();
            u.recvUnicastBytes   = static_cast<quint64>(obj["Ex.Recv.UnicastBytes_u64"].toVariant().toULongLong());
            u.recvBroadcastBytes = static_cast<quint64>(obj["Ex.Recv.BroadcastBytes_u64"].toVariant().toULongLong());
            u.sendUnicastBytes   = static_cast<quint64>(obj["Ex.Send.UnicastBytes_u64"].toVariant().toULongLong());
            u.sendBroadcastBytes = static_cast<quint64>(obj["Ex.Send.BroadcastBytes_u64"].toVariant().toULongLong());
            users.append(u);
        }
        emit enumUserReceived(profileId, hubName, users);
    });
}

void SoftEtherRpcClient::fetchUser(const ServerProfile &profile, const QString &hubName, const QString &userName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;
    params["Name_str"]    = userName;

    callRpc(profile, "GetUser", params, [this, profileId, hubName](const QJsonObject &res)
    {
        UserDetail u;
        u.hubName    = hubName;
        u.name       = res["Name_str"].toString();
        u.groupName  = res["GroupName_str"].toString();
        u.realname   = res["Realname_utf"].toString();
        u.note       = res["Note_utf"].toString();
        u.authType   = static_cast<quint32>(res["AuthType_u32"].toInteger());
        u.expireTime = res["ExpireTime_dt"].toString();
        emit userDetailReceived(profileId, u);
    });
}

void SoftEtherRpcClient::createUser(const ServerProfile &profile, const UserDetail &user)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"]   = user.hubName;
    params["Name_str"]      = user.name;
    params["GroupName_str"] = user.groupName;
    params["Realname_utf"]  = user.realname;
    params["Note_utf"]      = user.note;
    params["AuthType_u32"]  = static_cast<qint64>(user.authType);
    if (user.authType == 1)
    {
        params["Auth_Password_str"] = user.plainPassword;
    }

    callRpc(profile, "CreateUser", params, [this, profileId, hubName = user.hubName, name = user.name](const QJsonObject &)
    {
        emit userOperationSucceeded(profileId, hubName, tr("User \"%1\" created.").arg(name));
    });
}

void SoftEtherRpcClient::updateUser(const ServerProfile &profile, const UserDetail &user)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"]   = user.hubName;
    params["Name_str"]      = user.name;
    params["GroupName_str"] = user.groupName;
    params["Realname_utf"]  = user.realname;
    params["Note_utf"]      = user.note;
    params["AuthType_u32"]  = static_cast<qint64>(user.authType);
    if (!user.expireTime.isEmpty())
    {
        params["ExpireTime_dt"] = user.expireTime;
    }
    if (user.authType == 1 && !user.plainPassword.isEmpty())
    {
        params["Auth_Password_str"] = user.plainPassword;
    }

    callRpc(profile, "SetUser", params, [this, profileId, hubName = user.hubName, name = user.name](const QJsonObject &)
    {
        emit userOperationSucceeded(profileId, hubName, tr("User \"%1\" updated.").arg(name));
    });
}

void SoftEtherRpcClient::saveUserFull(const ServerProfile &profile, bool isEdit, const UserEditRequest &req)
{
    const QString profileId = profile.id;
    const QString hubName   = req.hubName;
    const QString userName  = req.name;

    QJsonObject params;
    params["HubName_str"]   = hubName;
    params["Name_str"]      = userName;
    params["GroupName_str"] = req.groupName;
    params["Realname_utf"]  = req.realname;
    params["Note_utf"]      = req.note;
    params["AuthType_u32"]  = static_cast<qint64>(req.authType);

    if (req.authType == 1) // Password Authentication
    {
        if (!isEdit || req.updatePassword)
        {
            params["Auth_Password_str"] = req.password;
        }
    }
    else if (req.authType == 2) // User Certificate Authentication
    {
        if (!req.userCertDer.isEmpty())
        {
            params["UserX_bin"] = QString::fromLatin1(req.userCertDer.toBase64());
        }
    }
    else if (req.authType == 3) // Root (Signed) Certificate Authentication
    {
        if (!req.rootCertCommonName.isEmpty())
        {
            params["CommonName_utf"] = req.rootCertCommonName;
        }
    }

    const QString method = isEdit ? QStringLiteral("SetUser") : QStringLiteral("CreateUser");
    callRpc(profile, method, params, [this, profileId, hubName, userName, isEdit](const QJsonObject &)
    {
        emit hubSubOperationSucceeded(
            profileId,
            hubName,
            isEdit ? tr("User \"%1\" updated.").arg(userName)
                   : tr("User \"%1\" created.").arg(userName));
    });
}

void SoftEtherRpcClient::deleteUser(const ServerProfile &profile, const QString &hubName, const QString &userName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;
    params["Name_str"]    = userName;

    callRpc(profile, "DeleteUser", params, [this, profileId, hubName, userName](const QJsonObject &)
    {
        emit userOperationSucceeded(profileId, hubName, tr("User \"%1\" deleted.").arg(userName));
    });
}

// ============================================================================
// Virtual HUB Group Management
// ============================================================================

void SoftEtherRpcClient::fetchEnumGroup(const ServerProfile &profile, const QString &hubName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;

    callRpc(profile, "EnumGroup", params, [this, profileId, hubName](const QJsonObject &res)
    {
        QList<GroupSummary> groups;
        const QJsonArray arr = res["GroupList"].toArray();
        for (const QJsonValue &val : arr)
        {
            const QJsonObject obj = val.toObject();
            GroupSummary g;
            g.name               = obj["Name_str"].toString();
            g.realname           = obj["Realname_utf"].toString();
            g.note               = obj["Note_utf"].toString();
            g.numUsers           = static_cast<quint32>(obj["NumUsers_u32"].toInteger());
            g.recvUnicastBytes   = static_cast<quint64>(obj["Ex.Recv.UnicastBytes_u64"].toVariant().toULongLong());
            g.recvBroadcastBytes = static_cast<quint64>(obj["Ex.Recv.BroadcastBytes_u64"].toVariant().toULongLong());
            g.sendUnicastBytes   = static_cast<quint64>(obj["Ex.Send.UnicastBytes_u64"].toVariant().toULongLong());
            g.sendBroadcastBytes = static_cast<quint64>(obj["Ex.Send.BroadcastBytes_u64"].toVariant().toULongLong());
            groups.append(g);
        }
        emit enumGroupReceived(profileId, hubName, groups);
    });
}

void SoftEtherRpcClient::createGroup(const ServerProfile &profile,
                                     const QString &hubName,
                                     const QString &name,
                                     const QString &realname,
                                     const QString &note)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"]  = hubName;
    params["Name_str"]     = name;
    params["Realname_utf"] = realname;
    params["Note_utf"]     = note;

    callRpc(profile, "CreateGroup", params, [this, profileId, hubName, name](const QJsonObject &)
    {
        emit groupOperationSucceeded(profileId, hubName, tr("Group \"%1\" created.").arg(name));
    });
}

void SoftEtherRpcClient::updateGroup(const ServerProfile &profile,
                                     const QString &hubName,
                                     const QString &name,
                                     const QString &realname,
                                     const QString &note)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"]  = hubName;
    params["Name_str"]     = name;
    params["Realname_utf"] = realname;
    params["Note_utf"]     = note;

    callRpc(profile, "SetGroup", params, [this, profileId, hubName, name](const QJsonObject &)
    {
        emit groupOperationSucceeded(profileId, hubName, tr("Group \"%1\" updated.").arg(name));
    });
}

void SoftEtherRpcClient::deleteGroup(const ServerProfile &profile, const QString &hubName, const QString &name)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;
    params["Name_str"]    = name;

    callRpc(profile, "DeleteGroup", params, [this, profileId, hubName, name](const QJsonObject &)
    {
        emit groupOperationSucceeded(profileId, hubName, tr("Group \"%1\" deleted.").arg(name));
    });
}

// ============================================================================
// Virtual HUB Session Management
// ============================================================================

void SoftEtherRpcClient::fetchEnumSession(const ServerProfile &profile, const QString &hubName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;

    callRpc(profile, "EnumSession", params, [this, profileId, hubName](const QJsonObject &res)
    {
        QList<SessionSummary> sessions;
        const QJsonArray arr = res["SessionList"].toArray();
        for (const QJsonValue &val : arr)
        {
            const QJsonObject obj = val.toObject();
            SessionSummary s;
            s.name             = obj["Name_str"].toString();
            s.username         = obj["Username_str"].toString();
            s.hostname         = obj["Hostname_str"].toString();
            s.clientIp         = obj["ClientIP_ip"].toString();
            s.currentNumTcp    = static_cast<quint32>(obj["CurrentNumTcp_u32"].toInteger());
            s.maxNumTcp        = static_cast<quint32>(obj["MaxNumTcp_u32"].toInteger());
            s.bridgeMode       = obj["BridgeMode_bool"].toBool();
            s.linkMode         = obj["LinkMode_bool"].toBool();
            s.secureNatMode    = obj["SecureNATMode_bool"].toBool();
            s.recvUnicastBytes = static_cast<quint64>(obj["PacketSize_u64"].toVariant().toULongLong());
            s.sendUnicastBytes = 0; // PacketSize_u64 already holds total transferred bytes
            sessions.append(s);
        }
        emit enumSessionReceived(profileId, hubName, sessions);
    });
}

void SoftEtherRpcClient::deleteSession(const ServerProfile &profile, const QString &hubName, const QString &sessionName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;
    params["Name_str"]    = sessionName;

    callRpc(profile, "DeleteSession", params, [this, profileId, hubName, sessionName](const QJsonObject &)
    {
        emit sessionDeleted(profileId, hubName, sessionName);
    });
}

// ============================================================================
// Local Bridge Management (Server-level)
// ============================================================================

void SoftEtherRpcClient::fetchEnumLocalBridge(const ServerProfile &profile)
{
    const QString profileId = profile.id;
    callRpc(profile, "EnumLocalBridge", QJsonObject{}, [this, profileId](const QJsonObject &res)
    {
        QList<LocalBridgeInfo> bridges;
        const QJsonArray arr = res["LocalBridgeList"].toArray();
        for (const QJsonValue &val : arr)
        {
            const QJsonObject obj = val.toObject();
            LocalBridgeInfo b;
            b.deviceName = obj["DeviceName_str"].toString();
            b.hubName    = obj.contains("HubNameLB_str")
                               ? obj["HubNameLB_str"].toString()
                               : obj["HubName_str"].toString();
            b.online     = obj["Online_bool"].toBool();
            b.active     = obj["Active_bool"].toBool();
            b.tapMode    = obj["TapMode_bool"].toBool();
            bridges.append(b);
        }
        emit enumLocalBridgeReceived(profileId, bridges);
    });
}

void SoftEtherRpcClient::fetchEnumEthernet(const ServerProfile &profile)
{
    const QString profileId = profile.id;
    callRpc(profile, "EnumEthernet", QJsonObject{}, [this, profileId](const QJsonObject &res)
    {
        QList<EthernetDevice> devices;
        const QJsonArray arr = res["EthList"].toArray();
        for (const QJsonValue &val : arr)
        {
            const QJsonObject obj = val.toObject();
            EthernetDevice d;
            d.deviceName            = obj["DeviceName_str"].toString();
            d.networkConnectionName = obj["NetworkConnectionName_utf"].toString();
            devices.append(d);
        }
        emit enumEthernetReceived(profileId, devices);
    });
}

void SoftEtherRpcClient::addLocalBridge(const ServerProfile &profile,
                                        const QString &hubName,
                                        const QString &deviceName,
                                        bool tapMode)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubNameLB_str"]  = hubName;
    params["DeviceName_str"] = deviceName;
    params["TapMode_bool"]   = tapMode;

    callRpc(profile, "AddLocalBridge", params, [this, profileId, hubName, deviceName](const QJsonObject &)
    {
        emit localBridgeOperationSucceeded(
            profileId,
            tr("Local bridge between \"%1\" and \"%2\" added.").arg(hubName, deviceName));
    });
}

void SoftEtherRpcClient::deleteLocalBridge(const ServerProfile &profile,
                                           const QString &hubName,
                                           const QString &deviceName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubNameLB_str"]  = hubName;
    params["DeviceName_str"] = deviceName;

    callRpc(profile, "DeleteLocalBridge", params, [this, profileId, hubName, deviceName](const QJsonObject &)
    {
        emit localBridgeOperationSucceeded(
            profileId,
            tr("Local bridge between \"%1\" and \"%2\" deleted.").arg(hubName, deviceName));
    });
}

// ============================================================================
// VPN Protocol Settings: OpenVPN / MS-SSTP / L2TP-IPsec (Server-level)
// ============================================================================

void SoftEtherRpcClient::fetchOpenVpnSstpConfig(const ServerProfile &profile)
{
    const QString profileId = profile.id;
    callRpc(profile, "GetOpenVpnSstpConfig", QJsonObject{}, [this, profileId](const QJsonObject &res)
    {
        OpenVpnSstpConfig cfg;
        cfg.enableOpenVpn          = res["EnableOpenVPN_bool"].toBool();
        cfg.enableSstp             = res["EnableSSTP_bool"].toBool();
        cfg.openVpnPortList        = res["OpenVPNPortList_str"].toString();
        cfg.openVpnObfuscation     = res["OpenVPNObfuscation_bool"].toBool();
        cfg.openVpnObfuscationMask = res["OpenVPNObfuscationMask_str"].toString();
        emit openVpnSstpConfigReceived(profileId, cfg);
    });
}

void SoftEtherRpcClient::saveOpenVpnSstpConfig(const ServerProfile &profile, const OpenVpnSstpConfig &config)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["EnableOpenVPN_bool"]         = config.enableOpenVpn;
    params["EnableSSTP_bool"]            = config.enableSstp;
    params["OpenVPNPortList_str"]        = config.openVpnPortList;
    params["OpenVPNObfuscation_bool"]    = config.openVpnObfuscation;
    params["OpenVPNObfuscationMask_str"] = config.openVpnObfuscationMask;

    callRpc(profile, "SetOpenVpnSstpConfig", params, [this, profileId](const QJsonObject &)
    {
        emit openVpnSstpConfigSaved(profileId);
    });
}

void SoftEtherRpcClient::makeOpenVpnConfigFile(const ServerProfile &profile)
{
    const QString profileId = profile.id;
    callRpc(profile, "MakeOpenVpnConfigFile", QJsonObject{}, [this, profileId](const QJsonObject &res)
    {
        const QByteArray b64     = res["Buffer_bin"].toString().toLatin1();
        const QByteArray zipData = QByteArray::fromBase64(b64);
        emit openVpnConfigZipReady(profileId, zipData);
    });
}

void SoftEtherRpcClient::fetchIPsecServices(const ServerProfile &profile)
{
    const QString profileId = profile.id;
    callRpc(profile, "GetIPsecServices", QJsonObject{}, [this, profileId](const QJsonObject &res)
    {
        IPsecServicesConfig cfg;
        cfg.l2tpRaw        = res["L2TP_Raw_bool"].toBool();
        cfg.l2tpIpsec      = res["L2TP_IPsec_bool"].toBool();
        cfg.etherIpIpsec   = res["EtherIP_IPsec_bool"].toBool();
        cfg.ipsecSecret    = res["IPsec_Secret_str"].toString();
        cfg.l2tpDefaultHub = res["L2TP_DefaultHub_str"].toString();
        emit ipsecServicesReceived(profileId, cfg);
    });
}

void SoftEtherRpcClient::saveIPsecServices(const ServerProfile &profile, const IPsecServicesConfig &config)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["L2TP_Raw_bool"]       = config.l2tpRaw;
    params["L2TP_IPsec_bool"]     = config.l2tpIpsec;
    params["EtherIP_IPsec_bool"]  = config.etherIpIpsec;
    params["IPsec_Secret_str"]    = config.ipsecSecret;
    params["L2TP_DefaultHub_str"] = config.l2tpDefaultHub;

    callRpc(profile, "SetIPsecServices", params, [this, profileId](const QJsonObject &)
    {
        emit ipsecServicesSaved(profileId);
    });
}

// ============================================================================
// TCP Listener Management (Server-level)
// ============================================================================

void SoftEtherRpcClient::fetchEnumListener(const ServerProfile &profile)
{
    const QString profileId = profile.id;
    callRpc(profile, "EnumListener", QJsonObject{}, [this, profileId](const QJsonObject &res)
    {
        QList<ListenerInfo> listeners;
        const QJsonArray arr = res["ListenerList"].toArray();
        for (const QJsonValue &val : arr)
        {
            const QJsonObject obj = val.toObject();
            ListenerInfo l;
            l.port    = static_cast<quint32>(obj["Ports_u32"].toInteger());
            l.enabled = obj["Enables_bool"].toBool();
            l.error   = obj["Errors_bool"].toBool();
            listeners.append(l);
        }
        emit enumListenerReceived(profileId, listeners);
    });
}

void SoftEtherRpcClient::createListener(const ServerProfile &profile, quint32 port, bool enable)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["Port_u32"]    = static_cast<qint64>(port);
    params["Enable_bool"] = enable;

    callRpc(profile, "CreateListener", params, [this, profileId, port](const QJsonObject &)
    {
        emit listenerOperationSucceeded(profileId, tr("TCP listener on port %1 added.").arg(port));
    });
}

void SoftEtherRpcClient::deleteListener(const ServerProfile &profile, quint32 port)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["Port_u32"] = static_cast<qint64>(port);

    callRpc(profile, "DeleteListener", params, [this, profileId, port](const QJsonObject &)
    {
        emit listenerOperationSucceeded(profileId, tr("TCP listener on port %1 deleted.").arg(port));
    });
}

void SoftEtherRpcClient::setListenerEnabled(const ServerProfile &profile, quint32 port, bool enable)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["Port_u32"]    = static_cast<qint64>(port);
    params["Enable_bool"] = enable;

    callRpc(profile, "EnableListener", params, [this, profileId, port, enable](const QJsonObject &)
    {
        emit listenerOperationSucceeded(
            profileId,
            enable ? tr("TCP listener on port %1 started.").arg(port)
                   : tr("TCP listener on port %1 stopped.").arg(port));
    });
}

// ============================================================================
// Server SSL Certificate & Dynamic DNS (Server-level)
// ============================================================================

void SoftEtherRpcClient::fetchServerCert(const ServerProfile &profile)
{
    const QString profileId = profile.id;
    callRpc(profile, "GetServerCert", QJsonObject{}, [this, profileId](const QJsonObject &res)
    {
        ServerCertInfo info;
        const QByteArray b64 = res["Cert_bin"].toString().toLatin1();
        info.certDer         = QByteArray::fromBase64(b64);
        info.isSelfSigned    = res["Flag1_bool"].toBool();
        emit serverCertReceived(profileId, info);
    });
}

void SoftEtherRpcClient::setServerCert(const ServerProfile &profile,
                                       const QByteArray &certPemOrDer,
                                       const QByteArray &keyPemOrDer)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["Cert_bin"] = QString::fromLatin1(certPemOrDer.toBase64());
    params["Key_bin"]  = QString::fromLatin1(keyPemOrDer.toBase64());

    callRpc(profile, "SetServerCert", params, [this, profileId](const QJsonObject &)
    {
        emit serverCertUpdated(profileId, tr("Server SSL certificate and private key imported."));
    });
}

void SoftEtherRpcClient::regenerateServerCert(const ServerProfile &profile, const QString &commonName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["Str1_str"] = commonName;

    callRpc(profile, "RegenerateServerCert", params, [this, profileId](const QJsonObject &)
    {
        emit serverCertUpdated(profileId, tr("Self-signed server certificate regenerated."));
    });
}

void SoftEtherRpcClient::fetchDDnsStatus(const ServerProfile &profile)
{
    const QString profileId = profile.id;
    callRpc(
        profile,
        "GetDDnsClientStatus",
        QJsonObject{},
        [this, profileId](const QJsonObject &res)
        {
            DDnsStatusInfo st;
            st.currentHostName = res["CurrentHostName_str"].toString();
            st.currentFqdn     = res["CurrentFqdn_str"].toString();
            st.dnsSuffix       = res["DnsSuffix_str"].toString();
            st.currentIPv4     = res["CurrentIPv4_str"].toString();
            st.currentIPv6     = res["CurrentIPv6_str"].toString();
            st.errIPv4         = static_cast<quint32>(res["Err_IPv4_u32"].toInteger());
            st.errIPv6         = static_cast<quint32>(res["Err_IPv6_u32"].toInteger());
            st.errStrIPv4      = res["ErrStr_IPv4_utf"].toString();
            st.errStrIPv6      = res["ErrStr_IPv6_utf"].toString();
            emit ddnsStatusReceived(profileId, st);
        },
        [this, profileId](int code, const QString &) -> bool
        {
            if (code == 33) // ERR_NOT_SUPPORTED (DDNS disabled on server)
            {
                emit ddnsNotSupported(profileId);
                return true;
            }
            return false;
        });
}

void SoftEtherRpcClient::changeDDnsHostname(const ServerProfile &profile, const QString &newHostname)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["Str1_str"] = newHostname;

    callRpc(profile, "ChangeDDnsClientHostname", params, [this, profileId, newHostname](const QJsonObject &)
    {
        emit ddnsHostnameChanged(profileId, tr("DDNS hostname changed to \"%1\".").arg(newHostname));
    });
}

// ============================================================================
// Server Configuration File (vpn_server.config)
// ============================================================================

void SoftEtherRpcClient::fetchConfig(const ServerProfile &profile)
{
    const QString profileId = profile.id;
    callRpc(profile, "GetConfig", QJsonObject{}, [this, profileId](const QJsonObject &res)
    {
        const QString fileName  = res["FileName_str"].toString();
        const QByteArray b64    = res["FileData_bin"].toString().toLatin1();
        const QByteArray data   = QByteArray::fromBase64(b64);
        emit configFileReceived(profileId, fileName, data);
    });
}

void SoftEtherRpcClient::uploadConfig(const ServerProfile &profile, const QByteArray &configData)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["FileName_str"] = QStringLiteral("vpn_server.config");
    params["FileData_bin"] = QString::fromLatin1(configData.toBase64());

    callRpc(profile, "SetConfig", params, [this, profileId](const QJsonObject &)
    {
        emit configFileUploaded(profileId);
    });
}

// ============================================================================
// Virtual HUB RADIUS & Trusted Root CA Management
// ============================================================================

void SoftEtherRpcClient::fetchHubRadius(const ServerProfile &profile, const QString &hubName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;

    callRpc(profile, "GetHubRadius", params, [this, profileId, hubName](const QJsonObject &res)
    {
        HubRadiusConfig cfg;
        cfg.radiusServerName    = res["RadiusServerName_str"].toString();
        cfg.radiusPort          = static_cast<quint32>(res["RadiusPort_u32"].toInteger());
        cfg.radiusSecret        = res["RadiusSecret_str"].toString();
        cfg.radiusRetryInterval = static_cast<quint32>(res["RadiusRetryInterval_u32"].toInteger());
        if (cfg.radiusPort == 0)
            cfg.radiusPort = 1812;
        if (cfg.radiusRetryInterval == 0)
            cfg.radiusRetryInterval = 500;
        emit hubRadiusReceived(profileId, hubName, cfg);
    });
}

void SoftEtherRpcClient::saveHubRadius(const ServerProfile &profile, const QString &hubName, const HubRadiusConfig &cfg)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"]             = hubName;
    params["RadiusServerName_str"]    = cfg.radiusServerName;
    params["RadiusPort_u32"]          = static_cast<qint64>(cfg.radiusPort);
    params["RadiusSecret_str"]        = cfg.radiusSecret;
    params["RadiusRetryInterval_u32"] = static_cast<qint64>(cfg.radiusRetryInterval);

    callRpc(profile, "SetHubRadius", params, [this, profileId, hubName](const QJsonObject &)
    {
        emit hubRadiusSaved(profileId, hubName);
    });
}

void SoftEtherRpcClient::fetchEnumHubCa(const ServerProfile &profile, const QString &hubName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;

    callRpc(
        profile,
        "EnumCa",
        params,
        [this, profileId, hubName](const QJsonObject &res)
        {
            QList<HubCaSummary> list;
            const QJsonArray arr = res["CAList"].toArray();
            for (const QJsonValue &val : arr)
            {
                const QJsonObject obj = val.toObject();
                HubCaSummary ca;
                ca.key         = static_cast<quint32>(obj["Key_u32"].toInteger());
                ca.subjectName = obj["SubjectName_utf"].toString();
                ca.issuerName  = obj["IssuerName_utf"].toString();
                ca.expires     = obj["Expires_dt"].toString();
                list.append(ca);
            }
            emit enumHubCaReceived(profileId, hubName, list);
        },
        [this, profileId, hubName](int code, const QString &) -> bool
        {
            if (code == 33) // ERR_NOT_SUPPORTED (e.g. cluster member)
            {
                emit hubCaNotSupported(profileId, hubName);
                return true;
            }
            return false;
        });
}

void SoftEtherRpcClient::addHubCa(const ServerProfile &profile, const QString &hubName, const QByteArray &certDer)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;
    params["Cert_bin"]    = QString::fromLatin1(certDer.toBase64());

    callRpc(profile, "AddCa", params, [this, profileId, hubName](const QJsonObject &)
    {
        emit hubCaOperationSucceeded(profileId, hubName, tr("Trusted CA certificate added."));
    });
}

void SoftEtherRpcClient::deleteHubCa(const ServerProfile &profile, const QString &hubName, quint32 key)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;
    params["Key_u32"]     = static_cast<qint64>(key);

    callRpc(profile, "DeleteCa", params, [this, profileId, hubName](const QJsonObject &)
    {
        emit hubCaOperationSucceeded(profileId, hubName, tr("Trusted CA certificate deleted."));
    });
}

// ============================================================================
// Virtual HUB SecureNAT Management
// ============================================================================

void SoftEtherRpcClient::setSecureNatEnabled(const ServerProfile &profile, const QString &hubName, bool enable)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;

    const QString method = enable ? QStringLiteral("EnableSecureNat") : QStringLiteral("DisableSecureNat");
    callRpc(profile, method, params, [this, profileId, hubName, enable](const QJsonObject &)
    {
        emit secureNatOperationSucceeded(
            profileId,
            hubName,
            enable ? tr("SecureNAT enabled on \"%1\".").arg(hubName)
                   : tr("SecureNAT disabled on \"%1\".").arg(hubName));
    });
}

void SoftEtherRpcClient::fetchSecureNatOption(const ServerProfile &profile, const QString &hubName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    // Note: GetSecureNATOption requires "RpcHubName_str" instead of "HubName_str"
    params["RpcHubName_str"] = hubName;

    callRpc(
        profile,
        "GetSecureNATOption",
        params,
        [this, profileId, hubName](const QJsonObject &res)
        {
            SecureNatOption opt;
            const QByteArray macBytes = QByteArray::fromBase64(res["MacAddress_bin"].toString().toLatin1());
            opt.macAddress            = formatMacAddress(macBytes);
            opt.ipAddress             = res["Ip_ip"].toString();
            opt.mask                  = res["Mask_ip"].toString();

            opt.useNat                = res["UseNat_bool"].toBool();
            opt.mtu                   = static_cast<quint32>(res["Mtu_u32"].toInteger());
            opt.natTcpTimeout         = static_cast<quint32>(res["NatTcpTimeout_u32"].toInteger());
            opt.natUdpTimeout         = static_cast<quint32>(res["NatUdpTimeout_u32"].toInteger());
            opt.saveLog               = res["SaveLog_bool"].toBool();

            opt.useDhcp               = res["UseDhcp_bool"].toBool();
            opt.dhcpLeaseIPStart      = res["DhcpLeaseIPStart_ip"].toString();
            opt.dhcpLeaseIPEnd        = res["DhcpLeaseIPEnd_ip"].toString();
            opt.dhcpSubnetMask        = res["DhcpSubnetMask_ip"].toString();
            opt.dhcpExpireTimeSpan    = static_cast<quint32>(res["DhcpExpireTimeSpan_u32"].toInteger());
            opt.dhcpGatewayAddress    = res["DhcpGatewayAddress_ip"].toString();
            opt.dhcpDnsServerAddress  = res["DhcpDnsServerAddress_ip"].toString();
            opt.dhcpDnsServerAddress2 = res["DhcpDnsServerAddress2_ip"].toString();
            opt.dhcpDomainName        = res["DhcpDomainName_str"].toString();
            opt.dhcpPushRoutes        = res["DhcpPushRoutes_str"].toString();
            opt.applyDhcpPushRoutes   = res["ApplyDhcpPushRoutes_bool"].toBool();

            emit secureNatOptionReceived(profileId, hubName, opt);
        },
        [this, profileId, hubName](int code, const QString &) -> bool
        {
            if (code == 38 || code == 33) // ERR_INVALID_PARAMETER / ERR_NOT_SUPPORTED
            {
                emit secureNatNotSupported(profileId, hubName);
                return true;
            }
            return false;
        });
}

void SoftEtherRpcClient::fetchSecureNatStatus(const ServerProfile &profile, const QString &hubName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;

    // Query GetHubStatus first because GetSecureNatStatus succeeds even when SecureNAT is disabled
    callRpc(
        profile,
        "GetHubStatus",
        params,
        [this, profile, profileId, hubName](const QJsonObject &hubRes)
        {
            if (!hubRes["SecureNATEnabled_bool"].toBool())
            {
                emit secureNatStatusChanged(profileId, hubName, false, QString());
                return;
            }

            QJsonObject snatParams;
            snatParams["HubName_str"] = hubName;

            callRpc(
                profile,
                "GetSecureNatStatus",
                snatParams,
                [this, profileId, hubName](const QJsonObject &res)
                {
                    QString mode = tr("User-Mode");
                    if (res["IsKernelMode_bool"].toBool())
                        mode = tr("Kernel-Mode");
                    else if (res["IsRawIpMode_bool"].toBool())
                        mode = tr("Raw IP Mode");

                    const QString summary = tr("%1 (DHCP: %2, TCP: %3, UDP: %4)")
                                                .arg(mode)
                                                .arg(res["NumDhcpClients_u32"].toInteger())
                                                .arg(res["NumTcpSessions_u32"].toInteger())
                                                .arg(res["NumUdpSessions_u32"].toInteger());
                    emit secureNatStatusChanged(profileId, hubName, true, summary);
                },
                [this, profileId, hubName](int, const QString &) -> bool
                {
                    emit secureNatStatusChanged(profileId, hubName, true, tr("Active"));
                    return true;
                });
        },
        [this, profileId, hubName](int, const QString &) -> bool
        {
            emit secureNatStatusChanged(profileId, hubName, false, QString());
            return true;
        });
}

void SoftEtherRpcClient::saveSecureNatOption(const ServerProfile &profile,
                                             const QString &hubName,
                                             const SecureNatOption &opt)
{
    const QString profileId = profile.id;
    QJsonObject params;
    // Note: SetSecureNATOption requires "RpcHubName_str" instead of "HubName_str"
    params["RpcHubName_str"] = hubName;

    const QByteArray macBytes = parseMacAddress(opt.macAddress);
    if (macBytes.size() == 6)
    {
        params["MacAddress_bin"] = QString::fromLatin1(macBytes.toBase64());
    }
    params["Ip_ip"]                    = opt.ipAddress;
    params["Mask_ip"]                  = opt.mask;

    params["UseNat_bool"]              = opt.useNat;
    params["Mtu_u32"]                  = static_cast<qint64>(opt.mtu);
    params["NatTcpTimeout_u32"]        = static_cast<qint64>(opt.natTcpTimeout);
    params["NatUdpTimeout_u32"]        = static_cast<qint64>(opt.natUdpTimeout);
    params["SaveLog_bool"]             = opt.saveLog;

    params["UseDhcp_bool"]             = opt.useDhcp;
    params["DhcpLeaseIPStart_ip"]      = opt.dhcpLeaseIPStart;
    params["DhcpLeaseIPEnd_ip"]        = opt.dhcpLeaseIPEnd;
    params["DhcpSubnetMask_ip"]        = opt.dhcpSubnetMask;
    params["DhcpExpireTimeSpan_u32"]   = static_cast<qint64>(opt.dhcpExpireTimeSpan);
    params["DhcpGatewayAddress_ip"]    = opt.dhcpGatewayAddress;
    params["DhcpDnsServerAddress_ip"]  = opt.dhcpDnsServerAddress;
    params["DhcpDnsServerAddress2_ip"] = opt.dhcpDnsServerAddress2;
    params["DhcpDomainName_str"]       = opt.dhcpDomainName;
    params["DhcpPushRoutes_str"]       = opt.dhcpPushRoutes;
    params["ApplyDhcpPushRoutes_bool"] = true;

    callRpc(profile, "SetSecureNATOption", params, [this, profileId, hubName](const QJsonObject &)
    {
        emit secureNatOperationSucceeded(profileId, hubName, tr("SecureNAT options saved."));
    });
}
