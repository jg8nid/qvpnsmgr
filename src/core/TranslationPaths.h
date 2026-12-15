// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <QCoreApplication>
#include <QStandardPaths>
#include <QStringList>

// Catalog discovery and loading must use the same search order.
inline QStringList translationSearchPaths()
{
    QStringList searchDirs;
    for (const QString &base : QStandardPaths::standardLocations(QStandardPaths::AppDataLocation))
    {
        searchDirs << base + QStringLiteral("/translations");
    }
    searchDirs << QCoreApplication::applicationDirPath() + QStringLiteral("/translations")
               << QStringLiteral(":/i18n");
    searchDirs.removeDuplicates();
    return searchDirs;
}
