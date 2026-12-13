// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "ui/MainWindow.h"

#include <QApplication>
#include <QCoreApplication>
#include <QIcon>
#include <QLibraryInfo>
#include <QLocale>
#include <QSettings>
#include <QStandardPaths>
#include <QString>
#include <QStringList>
#include <QTranslator>

namespace {

// Resolve target UI locale from persistent user settings ("system" or explicit tag).
QLocale resolveTargetLocale()
{
    QSettings settings("qvpnsmgr", "qvpnsmgr");
    const QString langPref = settings.value("ui/language", "system").toString();
    return (langPref == "system") ? QLocale::system() : QLocale(langPref);
}

// Install Qt base translations for standard dialogs when available.
void installQtBaseTranslator(QApplication &app, QTranslator &qtTranslator, const QLocale &locale)
{
    const QString translationsDir = QLibraryInfo::path(QLibraryInfo::TranslationsPath);
    if (qtTranslator.load(locale, "qtbase", "_", translationsDir))
    {
        app.installTranslator(&qtTranslator);
    }
}

// Search external and embedded translation directories and install the first match.
void installAppTranslator(QApplication &app, QTranslator &appTranslator, const QLocale &locale)
{
    if (locale.language() == QLocale::English)
    {
        return;
    }

    QStringList searchDirs;
    for (const QString &base : QStandardPaths::standardLocations(QStandardPaths::AppDataLocation))
    {
        searchDirs << base + QStringLiteral("/translations");
    }
    searchDirs << QCoreApplication::applicationDirPath() + QStringLiteral("/translations")
               << QStringLiteral(":/i18n");

    for (const QString &dir : searchDirs)
    {
        if (appTranslator.load(locale, "qvpnsmgr", "_", dir))
        {
            app.installTranslator(&appTranslator);
            break;
        }
    }
}

} // namespace

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    app.setApplicationName("qvpnsmgr");
    app.setDesktopFileName("qvpnsmgr");
    app.setApplicationVersion(QStringLiteral(QVPNSMGR_VERSION));
    app.setWindowIcon(QIcon(QStringLiteral(":/qvpnsmgr.svg")));

    const QLocale targetLocale = resolveTargetLocale();

    QTranslator qtTranslator;
    installQtBaseTranslator(app, qtTranslator, targetLocale);

    QTranslator appTranslator;
    installAppTranslator(app, appTranslator, targetLocale);

    MainWindow win;
    win.show();
    return app.exec();
}
