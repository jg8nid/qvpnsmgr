// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "ui/MainWindow.h"

#include <QApplication>
#include <QCoreApplication>
#include <QDialogButtonBox>
#include <QEvent>
#include <QIcon>
#include <QLibraryInfo>
#include <QLocale>
#include <QPushButton>
#include <QSettings>
#include <QStandardPaths>
#include <QString>
#include <QStringList>
#include <QTranslator>

namespace {

// Platform themes such as KDE load their own translations during QApplication startup.
QLocale configureUiLanguage()
{
    QSettings settings("qvpnsmgr", "qvpnsmgr");
    const QString langPref = settings.value("ui/language", "system").toString();
    if (langPref == "system")
        return QLocale::system();

    const QLocale locale(langPref);
    if (locale.language() == QLocale::C)
        return QLocale::system();

#ifdef Q_OS_LINUX
    qputenv("LANGUAGE", locale.uiLanguages().join(':').replace('-', '_').toUtf8());
#endif
    QLocale::setDefault(locale);
    // Native file pickers may use the desktop language regardless of Qt's translator.
    QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    return locale;
}

// Some platform themes supply untranslated Yes/No labels even with qtbase installed.
class ConfirmationButtonTranslator final : public QObject
{
protected:
    bool eventFilter(QObject *object, QEvent *event) override
    {
        if (event->type() != QEvent::Show)
            return false;
        auto *box = qobject_cast<QDialogButtonBox *>(object);
        if (!box)
            return false;

        if (auto *yes = box->button(QDialogButtonBox::Yes); yes && yes->text() == "&Yes")
            yes->setText(QCoreApplication::translate("QPlatformTheme", "&Yes"));
        if (auto *no = box->button(QDialogButtonBox::No); no && no->text() == "&No")
            no->setText(QCoreApplication::translate("QPlatformTheme", "&No"));
        return false;
    }
};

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
        // A valid but empty catalog must not hide translations in later directories.
        if (appTranslator.load(locale, "qvpnsmgr", "_", dir) && !appTranslator.isEmpty())
        {
            app.installTranslator(&appTranslator);
            break;
        }
    }
}

} // namespace

int main(int argc, char *argv[])
{
    const QLocale targetLocale = configureUiLanguage();
    QApplication app(argc, argv);
    app.setApplicationName("qvpnsmgr");
    app.setDesktopFileName("qvpnsmgr");
    app.setApplicationVersion(QStringLiteral(QVPNSMGR_VERSION));
    app.setWindowIcon(QIcon(QStringLiteral(":/qvpnsmgr.svg")));

    QTranslator qtTranslator;
    installQtBaseTranslator(app, qtTranslator, targetLocale);

    QTranslator appTranslator;
    installAppTranslator(app, appTranslator, targetLocale);

    ConfirmationButtonTranslator buttonTranslator;
    if (!qtTranslator.isEmpty())
        app.installEventFilter(&buttonTranslator);

    MainWindow win;
    win.show();
    return app.exec();
}
