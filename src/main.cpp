// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include <QApplication>
#include <QLibraryInfo>
#include <QLocale>
#include <QSettings>
#include <QTranslator>

#include "ui/MainWindow.h"

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    app.setApplicationName("qvpnsmgr");
    app.setApplicationVersion("0.1.0");

    // Resolve target UI locale from user preferences
    QSettings settings("qvpnsmgr", "qvpnsmgr");
    const QString langPref     = settings.value("ui/language", "system").toString();
    const QLocale targetLocale = (langPref == "system") ? QLocale::system() : QLocale(langPref);

    // Load Qt standard dialog translations (e.g. OK / Cancel / Yes / No)
    QTranslator qtTranslator;
    if (qtTranslator.load(targetLocale, "qtbase", "_",
                          QLibraryInfo::path(QLibraryInfo::TranslationsPath)))
    {
        app.installTranslator(&qtTranslator);
    }

    // Load embedded application translations (e.g. :/i18n/qvpnsmgr_ja.qm)
    QTranslator appTranslator;
    if (targetLocale.language() != QLocale::English)
    {
        if (appTranslator.load(targetLocale, "qvpnsmgr", "_", ":/i18n"))
        {
            app.installTranslator(&appTranslator);
        }
    }

    MainWindow win;
    win.show();
    return app.exec();
}
