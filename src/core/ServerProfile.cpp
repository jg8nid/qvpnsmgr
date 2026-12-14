// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "ServerProfile.h"

#include <QByteArray>
#include <QDateTime>
#include <QRegularExpression>
#include <QHash>
#include <QSettings>
#include <QStringList>
#include <QVariant>

namespace
{

// Escapes string values for SoftEther's declare-block config format ($XX hex escaping).
QString encodeSoftEtherConfigString(const QString &str)
{
    const QByteArray utf8 = str.toUtf8();
    QString out;
    out.reserve(utf8.size() * 2);

    for (unsigned char c : utf8)
    {
        if (c <= 0x20 || c == '$' || c == '"' || c == '\\' || c >= 0x7F)
        {
            out += QString("$%1").arg(c, 2, 16, QLatin1Char('0')).toUpper();
        }
        else
        {
            out += QLatin1Char(static_cast<char>(c));
        }
    }

    return out.isEmpty() ? QStringLiteral("$") : out;
}

// Decodes SoftEther's $XX hex-escaped string tokens back to UTF-8 text.
QString decodeSoftEtherConfigString(const QString &encoded)
{
    const QString s = encoded.trimmed();
    if (s == QStringLiteral("$"))
    {
        return QString();
    }

    QByteArray raw;
    raw.reserve(s.size());

    for (int i = 0; i < s.size(); ++i)
    {
        if (s[i] == QLatin1Char('$') && i + 2 < s.size())
        {
            bool ok = false;
            const int byteVal = s.mid(i + 1, 2).toInt(&ok, 16);
            if (ok)
            {
                raw.append(static_cast<char>(byteVal));
                i += 2;
                continue;
            }
        }
        raw.append(s[i].toLatin1());
    }

    return QString::fromUtf8(raw);
}

} // namespace

// --- ProfileStore ---

QList<ServerProfile> ProfileStore::loadAll()
{
    QSettings settings("qvpnsmgr", "qvpnsmgr");
    QList<ServerProfile> list;

    const int size = settings.beginReadArray("profiles");
    list.reserve(size);

    for (int i = 0; i < size; ++i)
    {
        settings.setArrayIndex(i);

        ServerProfile p;
        p.id = settings.value("id").toString();
        p.name = settings.value("name").toString();
        p.host = settings.value("host").toString();
        p.port = static_cast<quint16>(settings.value("port", 5555).toUInt());
        const auto mode = settings.value("passwordMode").toString();
        if (mode == "keychain")
            p.passwordMode = PasswordMode::Keychain;
        else if (mode == "prompt")
            p.passwordMode = PasswordMode::Prompt;
        else if (!settings.value("adminPassword").toString().isEmpty())
            p.passwordMode = PasswordMode::Legacy;
        p.hubName = settings.value("hubName").toString();
        p.trustedCertSha256 = settings.value("trustedCertSha256").toString();
        list.append(p);
    }

    settings.endArray();
    return list;
}

// Array indices change when profiles are removed. Preserve only unmigrated
// values already on disk, keyed by profile ID, never the session password.
static QHash<QString, QString> legacyPasswords(QSettings &settings)
{
    QHash<QString, QString> passwords;
    const int size = settings.beginReadArray("profiles");
    for (int i = 0; i < size; ++i)
    {
        settings.setArrayIndex(i);
        const QString password = settings.value("adminPassword").toString();
        if (!password.isEmpty())
            passwords.insert(settings.value("id").toString(), password);
    }
    settings.endArray();
    return passwords;
}

QString ProfileStore::legacyPassword(const QString &id)
{
    QSettings settings("qvpnsmgr", "qvpnsmgr");
    return legacyPasswords(settings).value(id);
}

bool ProfileStore::saveAll(const QList<ServerProfile> &profiles)
{
    QSettings settings("qvpnsmgr", "qvpnsmgr");
    const auto legacy = legacyPasswords(settings);
    settings.remove("profiles");
    settings.beginWriteArray("profiles");

    for (int i = 0; i < profiles.size(); ++i)
    {
        settings.setArrayIndex(i);
        const auto &p = profiles[i];

        settings.setValue("id", p.id);
        settings.setValue("name", p.name);
        settings.setValue("host", p.host);
        settings.setValue("port", p.port);
        if (p.passwordMode == PasswordMode::Legacy && legacy.contains(p.id))
            settings.setValue("adminPassword", legacy.value(p.id));
        else if (p.passwordMode == PasswordMode::Keychain)
            settings.setValue("passwordMode", "keychain");
        else if (p.passwordMode != PasswordMode::None)
            settings.setValue("passwordMode", "prompt");
        settings.setValue("hubName", p.hubName);
        settings.setValue("trustedCertSha256", p.trustedCertSha256);
    }

    settings.endArray();
    settings.sync();
    return settings.status() == QSettings::NoError;
}

// --- VpnFileCodec ---

QString VpnFileCodec::generateVpnFileContent(const VpnClientExportOptions &opts)
{
    const quint64 nowMs = static_cast<quint64>(QDateTime::currentMSecsSinceEpoch());
    const QString accName = encodeSoftEtherConfigString(opts.accountName.isEmpty() ? opts.hostName : opts.accountName);
    const QString hostStr = encodeSoftEtherConfigString(opts.hostName);
    const QString hubStr = encodeSoftEtherConfigString(opts.hubName.isEmpty() ? QStringLiteral("DEFAULT") : opts.hubName);
    const QString userStr = encodeSoftEtherConfigString(opts.userName);

    QStringList lines;
    // Write UTF-8 BOM followed by SoftEther standard configuration header
    lines << QStringLiteral("\uFEFF# Software Configuration File")
          << QStringLiteral("# ---------------------------")
          << QStringLiteral("# You may edit this file when the VPN Client / Server / Bridge program is not running.")
          << QStringLiteral("")
          << QStringLiteral("declare root")
          << QStringLiteral("{")
          << QStringLiteral("\tuint64 CreateDateTime %1").arg(nowMs)
          << QStringLiteral("\tuint64 UpdateDateTime %1").arg(nowMs)
          << QStringLiteral("\tstring AccountName %1").arg(accName)
          << QStringLiteral("\tstring DeviceName VPN")
          << QStringLiteral("\tbool CheckServerCert %1").arg(opts.checkServerCert ? QStringLiteral("true") : QStringLiteral("false"))
          << QStringLiteral("\tbool DisableQoS false")
          << QStringLiteral("\tbool NoRoutingTracking false")
          << QStringLiteral("\tbool StartupAccount false")
          << QStringLiteral("")
          << QStringLiteral("\tdeclare ClientAuth")
          << QStringLiteral("{")
          << QStringLiteral("\t\tuint AuthType 1")
          << QStringLiteral("\t\tstring Username %1").arg(userStr)
          << QStringLiteral("\t\tbyte HashedPassword $")
          << QStringLiteral("\t}")
          << QStringLiteral("")
          << QStringLiteral("\tdeclare ClientOption")
          << QStringLiteral("{")
          << QStringLiteral("\t\tstring AccountName %1").arg(accName)
          << QStringLiteral("\t\tuint AdditionalConnectionInterval 1")
          << QStringLiteral("\t\tuint ConnectionDisconnectSpan 0")
          << QStringLiteral("\t\tbool DisableUDP false")
          << QStringLiteral("\t\tbool HalfConnection false")
          << QStringLiteral("\t\tstring HostName %1").arg(hostStr)
          << QStringLiteral("\t\tstring HubName %1").arg(hubStr)
          << QStringLiteral("\t\tuint MaxConnection 8")
          << QStringLiteral("\t\tbool NoUdpAcceleration false")
          << QStringLiteral("\t\tuint Port %1").arg(opts.port)
          << QStringLiteral("\t\tuint PortUDP 0")
          << QStringLiteral("\t\tuint ProxyType 0")
          << QStringLiteral("\t\tuint RetryInterval 15")
          << QStringLiteral("\t\tbool UseCompress false")
          << QStringLiteral("\t\tbool UseEncrypt true")
          << QStringLiteral("\t}")
          << QStringLiteral("}")
          << QStringLiteral("");

    return lines.join(QStringLiteral("\r\n"));
}

bool VpnFileCodec::importFromVpnFile(const QString &fileContent, ServerProfile &outProfile, QString *outUserName)
{
    QString accountName;
    QString hostName;
    quint16 port = 0;
    QString hubName;
    QString userName;

    // Match top-level or nested scalar declarations (string / uint / bool)
    const QRegularExpression lineRe(QStringLiteral("^\\s*(string|uint|bool)\\s+(\\S+)\\s+(.*)$"));
    const QStringList lines = fileContent.split(QRegularExpression(QStringLiteral("\\r?\\n")));

    for (const QString &rawLine : lines)
    {
        const QString line = rawLine.trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#')))
        {
            continue;
        }

        const auto match = lineRe.match(line);
        if (!match.hasMatch())
        {
            continue;
        }

        const QString type = match.captured(1);
        const QString key = match.captured(2);
        const QString val = match.captured(3).trimmed();

        if (type == QStringLiteral("string"))
        {
            const QString decoded = decodeSoftEtherConfigString(val);
            if (key == QStringLiteral("AccountName") && accountName.isEmpty())
            {
                accountName = decoded;
            } else if (key == QStringLiteral("HostName"))
            {
                hostName = decoded;
            } else if (key == QStringLiteral("HubName"))
            {
                hubName = decoded;
            } else if (key == QStringLiteral("Username"))
            {
                userName = decoded;
            }
        } else if (type == QStringLiteral("uint") && key == QStringLiteral("Port"))
        {
            bool ok = false;
            const uint p = val.toUInt(&ok);
            if (ok && p > 0 && p <= 65535)
            {
                port = static_cast<quint16>(p);
            }
        }
    }

    if (hostName.isEmpty())
    {
        return false;
    }

    outProfile = ServerProfile::createNew();
    outProfile.name = accountName.isEmpty() ? hostName : accountName;
    outProfile.host = hostName;
    outProfile.port = (port > 0) ? port : 443;
    outProfile.hubName = hubName;
    if (outUserName)
    {
        *outUserName = userName;
    }
    return true;
}
