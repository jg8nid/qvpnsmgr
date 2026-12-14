// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#pragma once

#include <QList>
#include <QString>
#include <QUuid>
#include <QtGlobal>

enum class PasswordMode { None, Prompt, Keychain, Legacy };

// Connection profile representing a target SoftEther VPN Server (or specific Virtual HUB).
struct ServerProfile
{
    QString id;
    QString name;
    QString host;
    quint16 port = 5555;
    QString adminPassword;     // In memory only, never serialized by ProfileStore
    PasswordMode passwordMode = PasswordMode::None;
    QString hubName;           // Empty for Server Admin Mode; target HUB name for HUB Admin Mode
    QString trustedCertSha256; // Colon-separated uppercase hex SHA-256 fingerprint for TOFU verification

    // Creates a new profile initialized with a unique UUID identifier.
    static ServerProfile createNew()
    {
        ServerProfile profile;
        profile.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
        return profile;
    }
};

// Persistent storage helper for loading and saving server connection profiles.
class ProfileStore
{
public:
    static QList<ServerProfile> loadAll();
    static QString legacyPassword(const QString &id);
    static bool saveAll(const QList<ServerProfile> &profiles);
};

// --- SoftEther VPN Client Connection Setting File (.vpn) Import / Export ---

struct VpnClientExportOptions
{
    QString accountName;
    QString hostName;
    quint16 port = 443;
    QString hubName = QStringLiteral("DEFAULT");
    QString userName;
    bool checkServerCert = false;
};

class VpnFileCodec
{
public:
    // Generates a SoftEther VPN Client compatible .vpn configuration file text.
    static QString generateVpnFileContent(const VpnClientExportOptions &opts);

    // Parses a SoftEther .vpn file into a ServerProfile (returns false if host is missing).
    static bool importFromVpnFile(const QString &fileContent, ServerProfile &outProfile, QString *outUserName = nullptr);
};
