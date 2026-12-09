// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "SoftEtherRpcClient.h"

#include <QCryptographicHash>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSslError>
#include <QUrl>

namespace
{
#include <QHostAddress>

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

QString formatIpv6Bytes(const QByteArray &bytes)
{
    if (bytes.size() != 16)
        return QStringLiteral("::");

    Q_IPV6ADDR addr;
    memcpy(addr.c, bytes.constData(), 16);
    return QHostAddress(addr).toString();
}

QByteArray parseIpv6Bytes(const QString &ipStr)
{
    QHostAddress addr(ipStr.trimmed());
    if (addr.protocol() == QAbstractSocket::IPv6Protocol)
    {
        const Q_IPV6ADDR v6 = addr.toIPv6Address();
        return QByteArray(reinterpret_cast<const char *>(v6.c), 16);
    }
    return QByteArray(16, '\0');
}

SecurityPolicy parseSecurityPolicy(const QJsonObject &res)
{
    SecurityPolicy p;
    p.usePolicy                       = res["UsePolicy_bool"].toBool();
    p.access                          = res.contains("policy:Access_bool") ? res["policy:Access_bool"].toBool() : true;
    p.ver3                            = res.contains("policy:Ver3_bool") ? res["policy:Ver3_bool"].toBool() : true;
    p.fixPassword                     = res["policy:FixPassword_bool"].toBool();
    p.noSavePassword                  = res["policy:NoSavePassword_bool"].toBool();

    p.multiLogins                     = static_cast<quint32>(res["policy:MultiLogins_u32"].toInteger());
    p.maxConnection                   = static_cast<quint32>(res["policy:MaxConnection_u32"].toInteger());
    p.timeOut                         = static_cast<quint32>(res["policy:TimeOut_u32"].toInteger());
    p.autoDisconnect                  = static_cast<quint32>(res["policy:AutoDisconnect_u32"].toInteger());
    p.maxUpload                       = static_cast<quint32>(res["policy:MaxUpload_u32"].toInteger());
    p.maxDownload                     = static_cast<quint32>(res["policy:MaxDownload_u32"].toInteger());

    p.dhcpFilter                      = res["policy:DHCPFilter_bool"].toBool();
    p.dhcpForce                       = res["policy:DHCPForce_bool"].toBool();
    p.dhcpNoServer                    = res["policy:DHCPNoServer_bool"].toBool();
    p.dhcpV6Filter                    = res["policy:DHCPv6Filter_bool"].toBool();
    p.dhcpV6NoServer                  = res["policy:DHCPv6NoServer_bool"].toBool();
    p.checkIp                         = res["policy:CheckIP_bool"].toBool();
    p.checkIpv6                       = res["policy:CheckIPv6_bool"].toBool();
    p.checkMac                        = res["policy:CheckMac_bool"].toBool();
    p.arpDhcpOnly                     = res["policy:ArpDhcpOnly_bool"].toBool();

    p.maxIp                           = static_cast<quint32>(res["policy:MaxIP_u32"].toInteger());
    p.maxIpv6                         = static_cast<quint32>(res["policy:MaxIPv6_u32"].toInteger());
    p.maxMac                          = static_cast<quint32>(res["policy:MaxMac_u32"].toInteger());
    p.noBridge                        = res["policy:NoBridge_bool"].toBool();
    p.noRouting                       = res["policy:NoRouting_bool"].toBool();
    p.noRoutingV6                     = res["policy:NoRoutingV6_bool"].toBool();
    p.noServer                        = res["policy:NoServer_bool"].toBool();
    p.noServerV6                      = res["policy:NoServerV6_bool"].toBool();
    p.privacyFilter                   = res["policy:PrivacyFilter_bool"].toBool();
    p.monitorPort                     = res["policy:MonitorPort_bool"].toBool();
    p.noBroadcastLimiter              = res["policy:NoBroadcastLimiter_bool"].toBool();
    p.noQoS                           = res["policy:NoQoS_bool"].toBool();
    p.vlanId                          = static_cast<quint32>(res["policy:VLanId_u32"].toInteger());

    p.filterIpv4                      = res["policy:FilterIPv4_bool"].toBool();
    p.filterIpv6                      = res["policy:FilterIPv6_bool"].toBool();
    p.filterNonIp                     = res["policy:FilterNonIP_bool"].toBool();
    p.raFilter                        = res["policy:RAFilter_bool"].toBool();
    p.rsAndRaFilter                   = res["policy:RSandRAFilter_bool"].toBool();
    p.noIpv6DefaultRouterInRa         = res["policy:NoIPv6DefaultRouterInRA_bool"].toBool();
    p.noIpv6DefaultRouterInRaWhenIpv6 = res["policy:NoIPv6DefaultRouterInRAWhenIPv6_bool"].toBool();
    return p;
}

void writeSecurityPolicy(QJsonObject &params, const SecurityPolicy &p)
{
    params["UsePolicy_bool"]                                = p.usePolicy;
    params["policy:Access_bool"]                            = p.access;
    params["policy:Ver3_bool"]                              = p.ver3;
    params["policy:FixPassword_bool"]                       = p.fixPassword;
    params["policy:NoSavePassword_bool"]                    = p.noSavePassword;

    params["policy:MultiLogins_u32"]                        = static_cast<qint64>(p.multiLogins);
    params["policy:MaxConnection_u32"]                      = static_cast<qint64>(p.maxConnection);
    params["policy:TimeOut_u32"]                            = static_cast<qint64>(p.timeOut);
    params["policy:AutoDisconnect_u32"]                     = static_cast<qint64>(p.autoDisconnect);
    params["policy:MaxUpload_u32"]                          = static_cast<qint64>(p.maxUpload);
    params["policy:MaxDownload_u32"]                        = static_cast<qint64>(p.maxDownload);

    params["policy:DHCPFilter_bool"]                        = p.dhcpFilter;
    params["policy:DHCPForce_bool"]                         = p.dhcpForce;
    params["policy:DHCPNoServer_bool"]                      = p.dhcpNoServer;
    params["policy:DHCPv6Filter_bool"]                      = p.dhcpV6Filter;
    params["policy:DHCPv6NoServer_bool"]                    = p.dhcpV6NoServer;
    params["policy:CheckIP_bool"]                           = p.checkIp;
    params["policy:CheckIPv6_bool"]                         = p.checkIpv6;
    params["policy:CheckMac_bool"]                          = p.checkMac;
    params["policy:ArpDhcpOnly_bool"]                       = p.arpDhcpOnly;

    params["policy:MaxIP_u32"]                              = static_cast<qint64>(p.maxIp);
    params["policy:MaxIPv6_u32"]                            = static_cast<qint64>(p.maxIpv6);
    params["policy:MaxMac_u32"]                             = static_cast<qint64>(p.maxMac);
    params["policy:NoBridge_bool"]                          = p.noBridge;
    params["policy:NoRouting_bool"]                         = p.noRouting;
    params["policy:NoRoutingV6_bool"]                       = p.noRoutingV6;
    params["policy:NoServer_bool"]                          = p.noServer;
    params["policy:NoServerV6_bool"]                        = p.noServerV6;
    params["policy:PrivacyFilter_bool"]                     = p.privacyFilter;
    params["policy:MonitorPort_bool"]                       = p.monitorPort;
    params["policy:NoBroadcastLimiter_bool"]                = p.noBroadcastLimiter;
    params["policy:NoQoS_bool"]                             = p.noQoS;
    params["policy:VLanId_u32"]                             = static_cast<qint64>(p.vlanId);

    params["policy:FilterIPv4_bool"]                        = p.filterIpv4;
    params["policy:FilterIPv6_bool"]                        = p.filterIpv6;
    params["policy:FilterNonIP_bool"]                       = p.filterNonIp;
    params["policy:RAFilter_bool"]                          = p.raFilter;
    params["policy:RSandRAFilter_bool"]                     = p.rsAndRaFilter;
    params["policy:NoIPv6DefaultRouterInRA_bool"]           = p.noIpv6DefaultRouterInRa;
    params["policy:NoIPv6DefaultRouterInRAWhenIPv6_bool"]   = p.noIpv6DefaultRouterInRaWhenIpv6;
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
        u.hubName            = hubName;
        u.name               = res["Name_str"].toString();
        u.groupName          = res["GroupName_str"].toString();
        u.realname           = res["Realname_utf"].toString();
        u.note               = res["Note_utf"].toString();
        u.authType           = static_cast<quint32>(res["AuthType_u32"].toInteger());
        u.hashedKey          = QByteArray::fromBase64(res["HashedKey_bin"].toString().toLatin1());
        u.ntLmSecureHash     = QByteArray::fromBase64(res["NtLmSecureHash_bin"].toString().toLatin1());
        u.userCertDer        = QByteArray::fromBase64(res["UserX_bin"].toString().toLatin1());
        u.expireTime         = res["ExpireTime_dt"].toString();
        u.rootCertCommonName = res["CommonName_utf"].toString();
        u.policy             = parseSecurityPolicy(res);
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
    params["ExpireTime_dt"] = req.expireTime.isEmpty()
                                  ? QStringLiteral("1970-01-01T00:00:00.000Z")
                                  : req.expireTime;

    if (req.authType == 1) // Password Authentication
    {
        if (!isEdit || req.updatePassword)
        {
            params["Auth_Password_str"] = req.password;
        }
        else
        {
            if (!req.existingHashedKey.isEmpty())
                params["HashedKey_bin"] = QString::fromLatin1(req.existingHashedKey.toBase64());
            if (!req.existingNtLmSecureHash.isEmpty())
                params["NtLmSecureHash_bin"] = QString::fromLatin1(req.existingNtLmSecureHash.toBase64());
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

    writeSecurityPolicy(params, req.policy);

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

void SoftEtherRpcClient::fetchGroup(const ServerProfile &profile, const QString &hubName, const QString &name)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;
    params["Name_str"]    = name;

    callRpc(profile, "GetGroup", params, [this, profileId, hubName](const QJsonObject &res)
    {
        GroupDetail g;
        g.hubName  = hubName;
        g.name     = res["Name_str"].toString();
        g.realname = res["Realname_utf"].toString();
        g.note     = res["Note_utf"].toString();
        g.policy   = parseSecurityPolicy(res);
        emit groupDetailReceived(profileId, g);
    });
}

void SoftEtherRpcClient::saveGroupFull(const ServerProfile &profile, bool isEdit, const GroupDetail &group)
{
    const QString profileId = profile.id;
    const QString hubName   = group.hubName;
    const QString name      = group.name;

    QJsonObject params;
    params["HubName_str"]  = hubName;
    params["Name_str"]     = name;
    params["Realname_utf"] = group.realname;
    params["Note_utf"]     = group.note;
    writeSecurityPolicy(params, group.policy);

    const QString method = isEdit ? QStringLiteral("SetGroup") : QStringLiteral("CreateGroup");
    callRpc(profile, method, params, [this, profileId, hubName, name, isEdit](const QJsonObject &)
    {
        emit groupOperationSucceeded(
            profileId,
            hubName,
            isEdit ? tr("Group \"%1\" updated.").arg(name)
                   : tr("Group \"%1\" created.").arg(name));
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

// ============================================================================
// Virtual HUB Properties & Source IP Access Control List
// ============================================================================

void SoftEtherRpcClient::fetchHub(const ServerProfile &profile, const QString &hubName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;

    callRpc(profile, "GetHub", params, [this, profileId, hubName](const QJsonObject &res)
    {
        HubProperties props;
        props.hubName        = res["HubName_str"].toString();
        props.maxSession     = static_cast<quint32>(res["MaxSession_u32"].toInteger());
        props.noEnum         = res["NoEnum_bool"].toBool();
        props.online         = res["Online_bool"].toBool();
        props.hubType        = static_cast<quint32>(res["HubType_u32"].toInteger());
        props.hashedPassword = QByteArray::fromBase64(res["HashedPassword_bin"].toString().toLatin1());
        props.securePassword = QByteArray::fromBase64(res["SecurePassword_bin"].toString().toLatin1());
        emit hubPropertiesReceived(profileId, hubName, props);
    });
}

void SoftEtherRpcClient::saveHub(const ServerProfile &profile, const HubProperties &props)
{
    const QString profileId = profile.id;
    const QString hubName   = props.hubName;

    QJsonObject params;
    params["HubName_str"]    = hubName;
    params["MaxSession_u32"] = static_cast<qint64>(props.maxSession);
    params["NoEnum_bool"]    = props.noEnum;
    params["Online_bool"]    = props.online;
    params["HubType_u32"]    = static_cast<qint64>(props.hubType);

    if (!props.adminPasswordPlainText.isEmpty())
    {
        params["AdminPasswordPlainText_str"] = props.adminPasswordPlainText;
    }
    else
    {
        params["AdminPasswordPlainText_str"] = QString();
        if (!props.hashedPassword.isEmpty())
            params["HashedPassword_bin"] = QString::fromLatin1(props.hashedPassword.toBase64());
        if (!props.securePassword.isEmpty())
            params["SecurePassword_bin"] = QString::fromLatin1(props.securePassword.toBase64());
    }

    callRpc(profile, "SetHub", params, [this, profileId, hubName](const QJsonObject &)
    {
        emit hubPropertiesSaved(profileId, hubName);
    });
}

void SoftEtherRpcClient::fetchAcList(const ServerProfile &profile, const QString &hubName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;

    callRpc(profile, "GetAcList", params, [this, profileId, hubName](const QJsonObject &res)
    {
        QList<AcListItem> items;
        const QJsonArray arr = res["ACList"].toArray();
        for (const QJsonValue &val : arr)
        {
            const QJsonObject obj = val.toObject();
            AcListItem item;
            item.id         = static_cast<quint32>(obj["Id_u32"].toInteger());
            item.priority   = static_cast<quint32>(obj["Priority_u32"].toInteger());
            item.deny       = obj["Deny_bool"].toBool();
            item.masked     = obj["Masked_bool"].toBool();
            item.ipAddress  = obj["IpAddress_ip"].toString();
            item.subnetMask = obj["SubnetMask_ip"].toString();
            items.append(item);
        }
        emit acListReceived(profileId, hubName, items);
    });
}

void SoftEtherRpcClient::saveAcList(const ServerProfile &profile,
                                    const QString &hubName,
                                    const QList<AcListItem> &items)
{
    const QString profileId = profile.id;
    QJsonArray arr;
    for (int i = 0; i < items.size(); ++i)
    {
        const auto &item = items[i];
        QJsonObject obj;
        obj["Id_u32"]        = static_cast<qint64>(item.id > 0 ? item.id : (i + 1));
        obj["Priority_u32"]  = static_cast<qint64>(item.priority > 0 ? item.priority : (i + 1));
        obj["Deny_bool"]     = item.deny;
        obj["Masked_bool"]   = item.masked;
        obj["IpAddress_ip"]  = item.ipAddress;
        obj["SubnetMask_ip"] = item.masked ? item.subnetMask : QStringLiteral("255.255.255.255");
        arr.append(obj);
    }

    QJsonObject params;
    params["HubName_str"] = hubName;
    params["NumItem_u32"] = static_cast<qint64>(arr.size());
    params["ACList"]      = arr;

    callRpc(profile, "SetAcList", params, [this, profileId, hubName](const QJsonObject &)
    {
        emit acListSaved(profileId, hubName);
    });
}

// ============================================================================
// Virtual HUB Packet Filtering (Access List)
// ============================================================================

void SoftEtherRpcClient::fetchEnumAccess(const ServerProfile &profile, const QString &hubName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;

    callRpc(profile, "EnumAccess", params, [this, profileId, hubName](const QJsonObject &res)
    {
        QList<AccessListItem> items;
        const QJsonArray arr = res["AccessList"].toArray();
        for (const QJsonValue &val : arr)
        {
            const QJsonObject obj = val.toObject();
            AccessListItem item;
            item.id       = static_cast<quint32>(obj["Id_u32"].toInteger());
            item.note     = obj["Note_utf"].toString();
            item.active   = obj["Active_bool"].toBool();
            item.priority = static_cast<quint32>(obj["Priority_u32"].toInteger());
            item.discard  = obj["Discard_bool"].toBool();

            item.isIPv6 = obj["IsIPv6_bool"].toBool();
            if (item.isIPv6)
            {
                item.srcIpAddress   = formatIpv6Bytes(QByteArray::fromBase64(obj["SrcIpAddress6_bin"].toString().toLatin1()));
                item.srcSubnetMask  = formatIpv6Bytes(QByteArray::fromBase64(obj["SrcSubnetMask6_bin"].toString().toLatin1()));
                item.destIpAddress  = formatIpv6Bytes(QByteArray::fromBase64(obj["DestIpAddress6_bin"].toString().toLatin1()));
                item.destSubnetMask = formatIpv6Bytes(QByteArray::fromBase64(obj["DestSubnetMask6_bin"].toString().toLatin1()));
            }
            else
            {
                item.srcIpAddress   = obj["SrcIpAddress_ip"].toString();
                item.srcSubnetMask  = obj["SrcSubnetMask_ip"].toString();
                item.destIpAddress  = obj["DestIpAddress_ip"].toString();
                item.destSubnetMask = obj["DestSubnetMask_ip"].toString();
            }

            item.protocol      = static_cast<quint32>(obj["Protocol_u32"].toInteger());
            item.srcPortStart  = static_cast<quint32>(obj["SrcPortStart_u32"].toInteger());
            item.srcPortEnd    = static_cast<quint32>(obj["SrcPortEnd_u32"].toInteger());
            item.destPortStart = static_cast<quint32>(obj["DestPortStart_u32"].toInteger());
            item.destPortEnd   = static_cast<quint32>(obj["DestPortEnd_u32"].toInteger());

            item.srcUsername  = obj["SrcUsername_str"].toString();
            item.destUsername = obj["DestUsername_str"].toString();

            item.checkSrcMac   = obj["CheckSrcMac_bool"].toBool();
            item.srcMacAddress = formatMacAddress(QByteArray::fromBase64(obj["SrcMacAddress_bin"].toString().toLatin1()));
            item.srcMacMask    = formatMacAddress(QByteArray::fromBase64(obj["SrcMacMask_bin"].toString().toLatin1()));

            item.checkDstMac   = obj["CheckDstMac_bool"].toBool();
            item.dstMacAddress = formatMacAddress(QByteArray::fromBase64(obj["DstMacAddress_bin"].toString().toLatin1()));
            item.dstMacMask    = formatMacAddress(QByteArray::fromBase64(obj["DstMacMask_bin"].toString().toLatin1()));

            item.checkTcpState = obj["CheckTcpState_bool"].toBool();
            item.established   = obj["Established_bool"].toBool();
            item.delay         = static_cast<quint32>(obj["Delay_u32"].toInteger());
            item.jitter        = static_cast<quint32>(obj["Jitter_u32"].toInteger());
            item.loss          = static_cast<quint32>(obj["Loss_u32"].toInteger());
            item.redirectUrl   = obj["RedirectUrl_str"].toString();

            items.append(item);
        }
        emit enumAccessReceived(profileId, hubName, items);
    });
}

void SoftEtherRpcClient::saveAccessList(const ServerProfile &profile,
                                        const QString &hubName,
                                        const QList<AccessListItem> &items)
{
    const QString profileId = profile.id;
    QJsonArray arr;
    for (int i = 0; i < items.size(); ++i)
    {
        const auto &item = items[i];
        QJsonObject obj;
        obj["Id_u32"]       = static_cast<qint64>(item.id > 0 ? item.id : (i + 1));
        obj["Note_utf"]     = item.note;
        obj["Active_bool"]  = item.active;
        obj["Priority_u32"] = static_cast<qint64>(item.priority);
        obj["Discard_bool"] = item.discard;
        obj["IsIPv6_bool"]  = item.isIPv6;

        if (item.isIPv6)
        {
            obj["SrcIpAddress6_bin"]   = QString::fromLatin1(parseIpv6Bytes(item.srcIpAddress).toBase64());
            obj["SrcSubnetMask6_bin"]  = QString::fromLatin1(parseIpv6Bytes(item.srcSubnetMask).toBase64());
            obj["DestIpAddress6_bin"]  = QString::fromLatin1(parseIpv6Bytes(item.destIpAddress).toBase64());
            obj["DestSubnetMask6_bin"] = QString::fromLatin1(parseIpv6Bytes(item.destSubnetMask).toBase64());
            obj["SrcIpAddress_ip"]     = QStringLiteral("0.0.0.0");
            obj["SrcSubnetMask_ip"]    = QStringLiteral("0.0.0.0");
            obj["DestIpAddress_ip"]    = QStringLiteral("0.0.0.0");
            obj["DestSubnetMask_ip"]   = QStringLiteral("0.0.0.0");
        }
        else
        {
            obj["SrcIpAddress_ip"]   = item.srcIpAddress.isEmpty() ? QStringLiteral("0.0.0.0") : item.srcIpAddress;
            obj["SrcSubnetMask_ip"]  = item.srcSubnetMask.isEmpty() ? QStringLiteral("0.0.0.0") : item.srcSubnetMask;
            obj["DestIpAddress_ip"]  = item.destIpAddress.isEmpty() ? QStringLiteral("0.0.0.0") : item.destIpAddress;
            obj["DestSubnetMask_ip"] = item.destSubnetMask.isEmpty() ? QStringLiteral("0.0.0.0") : item.destSubnetMask;
        }

        obj["Protocol_u32"]      = static_cast<qint64>(item.protocol);
        obj["SrcPortStart_u32"]  = static_cast<qint64>(item.srcPortStart);
        obj["SrcPortEnd_u32"]    = static_cast<qint64>(item.srcPortEnd);
        obj["DestPortStart_u32"] = static_cast<qint64>(item.destPortStart);
        obj["DestPortEnd_u32"]   = static_cast<qint64>(item.destPortEnd);

        obj["SrcUsername_str"]  = item.srcUsername;
        obj["DestUsername_str"] = item.destUsername;

        const QByteArray zeroMac(6, '\0');
        const QByteArray srcMac  = parseMacAddress(item.srcMacAddress);
        const QByteArray srcMask = parseMacAddress(item.srcMacMask);
        const QByteArray dstMac  = parseMacAddress(item.dstMacAddress);
        const QByteArray dstMask = parseMacAddress(item.dstMacMask);

        obj["CheckSrcMac_bool"]  = item.checkSrcMac;
        obj["SrcMacAddress_bin"] = QString::fromLatin1((srcMac.size() == 6 ? srcMac : zeroMac).toBase64());
        obj["SrcMacMask_bin"]    = QString::fromLatin1((srcMask.size() == 6 ? srcMask : zeroMac).toBase64());

        obj["CheckDstMac_bool"]  = item.checkDstMac;
        obj["DstMacAddress_bin"] = QString::fromLatin1((dstMac.size() == 6 ? dstMac : zeroMac).toBase64());
        obj["DstMacMask_bin"]    = QString::fromLatin1((dstMask.size() == 6 ? dstMask : zeroMac).toBase64());

        obj["CheckTcpState_bool"] = item.checkTcpState;
        obj["Established_bool"]   = item.established;
        obj["Delay_u32"]          = static_cast<qint64>(item.delay);
        obj["Jitter_u32"]         = static_cast<qint64>(item.jitter);
        obj["Loss_u32"]           = static_cast<qint64>(item.loss);
        obj["RedirectUrl_str"]    = item.redirectUrl;

        arr.append(obj);
    }

    QJsonObject params;
    params["HubName_str"] = hubName;
    params["AccessList"]  = arr;

    callRpc(profile, "SetAccessList", params, [this, profileId, hubName](const QJsonObject &)
    {
        emit accessListSaved(profileId, hubName);
    });
}

// ============================================================================
// Virtual HUB Cascade Connection (Link) Management
// ============================================================================

void SoftEtherRpcClient::fetchEnumLink(const ServerProfile &profile, const QString &hubName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"] = hubName;

    callRpc(profile, "EnumLink", params, [this, profileId, hubName](const QJsonObject &res)
    {
        QList<LinkSummary> links;
        const QJsonArray arr = res["LinkList"].toArray();
        for (const QJsonValue &val : arr)
        {
            const QJsonObject obj = val.toObject();
            LinkSummary l;
            l.accountName   = obj["AccountName_utf"].toString();
            l.online        = obj["Online_bool"].toBool();
            l.connected     = obj["Connected_bool"].toBool();
            l.hostname      = obj["Hostname_str"].toString();
            l.targetHubName = obj["TargetHubName_str"].toString();
            l.lastError     = static_cast<quint32>(obj["LastError_u32"].toInteger());
            links.append(l);
        }
        emit enumLinkReceived(profileId, hubName, links);
    });
}

void SoftEtherRpcClient::fetchLink(const ServerProfile &profile, const QString &hubName, const QString &accountName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    // Note: In GetLink/CreateLink/SetLink, HubName_Ex_str is the local HUB and HubName_str is the target HUB
    params["HubName_Ex_str"]  = hubName;
    params["AccountName_utf"] = accountName;

    callRpc(profile, "GetLink", params, [this, profileId, hubName](const QJsonObject &res)
    {
        LinkDetail d;
        d.hubName           = hubName;
        d.accountName       = res["AccountName_utf"].toString();
        d.online            = res["Online_bool"].toBool();

        d.hostname          = res["Hostname_str"].toString();
        d.port              = static_cast<quint32>(res["Port_u32"].toInteger());
        d.targetHubName     = res["HubName_str"].toString();
        d.proxyType         = static_cast<quint32>(res["ProxyType_u32"].toInteger());
        d.proxyName         = res["ProxyName_str"].toString();
        d.proxyPort         = static_cast<quint32>(res["ProxyPort_u32"].toInteger());
        d.proxyUsername     = res["ProxyUsername_str"].toString();
        d.proxyPassword     = res["ProxyPassword_str"].toString();
        d.numRetry          = static_cast<quint32>(res["NumRetry_u32"].toVariant().toUInt());
        d.retryInterval     = static_cast<quint32>(res["RetryInterval_u32"].toInteger());
        d.maxConnection     = static_cast<quint32>(res["MaxConnection_u32"].toInteger());
        d.useEncrypt        = res["UseEncrypt_bool"].toBool();
        d.useCompress       = res["UseCompress_bool"].toBool();
        d.halfConnection    = res["HalfConnection_bool"].toBool();
        d.noRoutingTracking = res["NoRoutingTracking_bool"].toBool();
        d.noUdpAcceleration = res["NoUdpAcceleration_bool"].toBool();
        d.disableQoS        = res["DisableQoS_bool"].toBool();

        d.authType          = static_cast<quint32>(res["AuthType_u32"].toInteger());
        d.username          = res["Username_str"].toString();
        d.checkServerCert   = res["CheckServerCert_bool"].toBool();
        d.serverCertDer     = QByteArray::fromBase64(res["ServerCert_bin"].toString().toLatin1());
        d.clientCertDer     = QByteArray::fromBase64(res["ClientX_bin"].toString().toLatin1());
        d.clientKeyDer      = QByteArray::fromBase64(res["ClientK_bin"].toString().toLatin1());

        emit linkDetailReceived(profileId, hubName, d);
    });
}

void SoftEtherRpcClient::saveLink(const ServerProfile &profile, bool isEdit, const LinkDetail &link)
{
    const QString profileId   = profile.id;
    const QString hubName     = link.hubName;
    const QString accountName = link.accountName;

    QJsonObject params;
    // Note: In CreateLink/SetLink, HubName_Ex_str is the local HUB and HubName_str is the destination HUB
    params["HubName_Ex_str"]         = hubName;
    params["HubName_str"]            = link.targetHubName;
    params["AccountName_utf"]        = accountName;
    params["Online_bool"]            = link.online;

    params["Hostname_str"]           = link.hostname;
    params["Port_u32"]               = static_cast<qint64>(link.port);
    params["ProxyType_u32"]          = static_cast<qint64>(link.proxyType);
    params["ProxyName_str"]          = link.proxyName;
    params["ProxyPort_u32"]          = static_cast<qint64>(link.proxyPort);
    params["ProxyUsername_str"]      = link.proxyUsername;
    params["ProxyPassword_str"]      = link.proxyPassword;
    params["NumRetry_u32"]           = static_cast<qint64>(link.numRetry);
    params["RetryInterval_u32"]      = static_cast<qint64>(link.retryInterval);
    params["MaxConnection_u32"]      = static_cast<qint64>(link.maxConnection);
    params["UseEncrypt_bool"]        = link.useEncrypt;
    params["UseCompress_bool"]       = link.useCompress;
    params["HalfConnection_bool"]    = link.halfConnection;
    params["NoRoutingTracking_bool"] = link.noRoutingTracking;
    params["NoUdpAcceleration_bool"] = link.noUdpAcceleration;
    params["DisableQoS_bool"]        = link.disableQoS;

    params["AuthType_u32"]           = static_cast<qint64>(link.authType);
    params["Username_str"]           = link.username;
    if (link.authType == 1 && (!isEdit || link.updatePassword))
    {
        params["PlainPassword_str"] = link.plainPassword;
    }
    if (link.authType == 3)
    {
        if (!link.clientCertDer.isEmpty())
            params["ClientX_bin"] = QString::fromLatin1(link.clientCertDer.toBase64());
        if (!link.clientKeyDer.isEmpty())
            params["ClientK_bin"] = QString::fromLatin1(link.clientKeyDer.toBase64());
    }

    params["CheckServerCert_bool"] = link.checkServerCert;
    if (!link.serverCertDer.isEmpty())
    {
        params["ServerCert_bin"] = QString::fromLatin1(link.serverCertDer.toBase64());
    }

    // Default security policy required for cascade traffic flow
    params["policy:Access_bool"] = true;
    params["policy:Ver3_bool"]   = true;

    const QString method = isEdit ? QStringLiteral("SetLink") : QStringLiteral("CreateLink");
    callRpc(profile, method, params, [this, profileId, hubName, accountName, isEdit](const QJsonObject &)
    {
        emit linkOperationSucceeded(
            profileId,
            hubName,
            isEdit ? tr("Cascade connection \"%1\" updated.").arg(accountName)
                   : tr("Cascade connection \"%1\" created.").arg(accountName));
    });
}

void SoftEtherRpcClient::deleteLink(const ServerProfile &profile, const QString &hubName, const QString &accountName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"]     = hubName;
    params["AccountName_utf"] = accountName;

    callRpc(profile, "DeleteLink", params, [this, profileId, hubName, accountName](const QJsonObject &)
    {
        emit linkOperationSucceeded(profileId, hubName, tr("Cascade connection \"%1\" deleted.").arg(accountName));
    });
}

void SoftEtherRpcClient::setLinkOnline(const ServerProfile &profile,
                                       const QString &hubName,
                                       const QString &accountName,
                                       bool online)
{
    const QString profileId = profile.id;
    QJsonObject params;
    params["HubName_str"]     = hubName;
    params["AccountName_utf"] = accountName;

    const QString method = online ? QStringLiteral("SetLinkOnline") : QStringLiteral("SetLinkOffline");
    callRpc(profile, method, params, [this, profileId, hubName, accountName, online](const QJsonObject &)
    {
        emit linkOperationSucceeded(
            profileId,
            hubName,
            online ? tr("Cascade connection \"%1\" set Online.").arg(accountName)
                   : tr("Cascade connection \"%1\" set Offline.").arg(accountName));
    });
}

void SoftEtherRpcClient::fetchLinkStatus(const ServerProfile &profile,
                                         const QString &hubName,
                                         const QString &accountName)
{
    const QString profileId = profile.id;
    QJsonObject params;
    // Note: GetLinkStatus also requires HubName_Ex_str for the local HUB name
    params["HubName_Ex_str"]  = hubName;
    params["AccountName_utf"] = accountName;

    callRpc(
        profile,
        "GetLinkStatus",
        params,
        [this, profileId, hubName, accountName](const QJsonObject &res)
        {
            const bool connected   = res["Connected_bool"].toBool();
            const QString serverIp = res["ServerName_str"].toString();
            const quint32 port     = static_cast<quint32>(res["ServerPort_u32"].toInteger());
            const QString cipher   = res["CipherName_str"].toString();
            const quint64 rxBytes  = static_cast<quint64>(res["Recv.UnicastBytes_u64"].toVariant().toULongLong()) +
                                     static_cast<quint64>(res["Recv.BroadcastBytes_u64"].toVariant().toULongLong());
            const quint64 txBytes  = static_cast<quint64>(res["Send.UnicastBytes_u64"].toVariant().toULongLong()) +
                                     static_cast<quint64>(res["Send.BroadcastBytes_u64"].toVariant().toULongLong());

            QString summary;
            if (connected)
            {
                const QString proto = res["UnderlayProtocol_str"].toString();
                summary = tr("Connected to %1:%2\nCipher: %3 | Protocol: %4\nRX: %5 B | TX: %6 B")
                              .arg(serverIp)
                              .arg(port)
                              .arg(cipher.isEmpty() ? tr("None") : cipher)
                              .arg(proto.isEmpty() ? tr("Standard") : proto)
                              .arg(rxBytes)
                              .arg(txBytes);
            }
            else
            {
                const quint32 st = static_cast<quint32>(res["SessionStatus_u32"].toInteger());
                summary = tr("Online (Connecting / Retrying... Session Status: %1)").arg(st);
            }
            emit linkStatusReceived(profileId, hubName, accountName, summary);
        },
        [this, profileId, hubName, accountName](int code, const QString &) -> bool
        {
            if (code == 61) // ERR_LINK_IS_OFFLINE
            {
                emit linkStatusReceived(profileId, hubName, accountName,
                                        tr("Offline (Cascade connection is currently stopped)."));
                return true;
            }
            return false;
        });
}
