// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "ServerProfile.h"

#include <QSettings>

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
        p.id                = settings.value("id").toString();
        p.name              = settings.value("name").toString();
        p.host              = settings.value("host").toString();
        p.port              = static_cast<quint16>(settings.value("port", 5555).toUInt());
        p.adminPassword     = settings.value("adminPassword").toString();
        p.hubName           = settings.value("hubName").toString();
        p.trustedCertSha256 = settings.value("trustedCertSha256").toString();
        list.append(p);
    }

    settings.endArray();
    return list;
}

void ProfileStore::saveAll(const QList<ServerProfile> &profiles)
{
    QSettings settings("qvpnsmgr", "qvpnsmgr");
    settings.beginWriteArray("profiles");

    for (int i = 0; i < profiles.size(); ++i)
    {
        settings.setArrayIndex(i);
        const auto &p = profiles[i];

        settings.setValue("id", p.id);
        settings.setValue("name", p.name);
        settings.setValue("host", p.host);
        settings.setValue("port", p.port);
        settings.setValue("adminPassword", p.adminPassword);
        settings.setValue("hubName", p.hubName);
        settings.setValue("trustedCertSha256", p.trustedCertSha256);
    }

    settings.endArray();
    settings.sync();
}
