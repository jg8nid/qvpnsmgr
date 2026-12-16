// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "core/TranslationPaths.h"
#include "MainWindow.h"
#include "PasswordEdit.h"
#include "RpcStatus.h"
#include "core/PasswordStore.h"
#include "ClusterAndSyslogDialog.h"
#include "ConfigFileDialog.h"
#include "HubManageDialog.h"
#include "L3SwitchDialog.h"
#include "LocalBridgeDialog.h"
#include "LogViewerDialog.h"
#include "ProfileDialog.h"
#include "ProtocolSettingsDialog.h"
#include "ServerCertAndDdnsDialog.h"

#include <QAbstractItemView>
#include <QActionGroup>
#include <QCheckBox>
#include <QColor>
#include <QCoreApplication>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFont>
#include <QFontDatabase>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIODevice>
#include <QIcon>
#include <QLabel>
#include <QKeySequence>
#include <QLineEdit>
#include <QList>
#include <QLocale>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QRegularExpression>
#include <QResizeEvent>
#include <QSet>
#include <QSettings>
#include <QSizePolicy>
#include <QSpinBox>
#include <QSplitter>
#include <QSslCertificate>
#include <QStatusBar>
#include <QString>
#include <QStringList>
#include <QToolBar>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>
#include <QVariant>
#include <QWidget>

namespace
{
    // Creates a small circular status indicator icon for connection profile list items.
    QIcon makeStatusDotIcon(const QColor &color)
    {
        QPixmap pm(12, 12);
        pm.fill(Qt::transparent);

        QPainter painter(&pm);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.setBrush(color);
        painter.setPen(Qt::NoPen);
        painter.drawEllipse(2, 2, 8, 8);
        return QIcon(pm);
    }
} // namespace

// --- Constructor & UI Initialization ---

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent), m_client(new SoftEtherRpcClient(this))
{
    setWindowTitle(tr("qvpnsmgr - SoftEther VPN Server Manager"));
    resize(1240, 640);

    // Populate the language menu from the available Qt translation catalogs.
    auto *langMenu = new QMenu(tr("&Language"), this);
    auto *langGroup = new QActionGroup(langMenu);

    QSettings appSettings("qvpnsmgr", "qvpnsmgr");
    const QString currentLang = appSettings.value("ui/language", "system").toString();

    auto addLangAction = [&](const QString &label, const QString &code)
    {
        QAction *act = langMenu->addAction(label);
        act->setCheckable(true);
        act->setChecked(currentLang == code);
        langGroup->addAction(act);
        connect(act, &QAction::triggered, this,
            [this, code]()
            {
                QSettings s("qvpnsmgr", "qvpnsmgr");
                s.setValue("ui/language", code);
                QMessageBox::information(this, tr("Language Changed"),
                                         tr("Please restart qvpnsmgr to apply the new language setting."));
            });
    };

    addLangAction(tr("System Default"), "system");
    addLangAction("English", "en");

    QSet<QString> discoveredCodes;
    const QRegularExpression re("^qvpnsmgr_(.+)\\.qm$");

    for (const QString &dirPath : translationSearchPaths())
    {
        QDir i18nDir(dirPath);
        if (!i18nDir.exists())
            continue;

        const QStringList qmFiles = i18nDir.entryList({"qvpnsmgr_*.qm"}, QDir::Files, QDir::Name);
        for (const QString &fileName : qmFiles)
        {
            const auto match = re.match(fileName);
            if (!match.hasMatch())
                continue;

            const QString code = match.captured(1);
            if (code != "en")
            {
                discoveredCodes.insert(code);
            }
        }
    }

    QStringList sortedCodes = discoveredCodes.values();
    sortedCodes.sort();

    for (const QString &code : sortedCodes)
    {
        const QLocale loc(code);
        QString label = loc.nativeLanguageName();
        if (!label.isEmpty())
        {
            label[0] = label[0].toUpper();
        }
        else
        {
            label = code;
        }

        if (code.contains('_'))
        {
            const QString territory = loc.nativeTerritoryName();
            if (!territory.isEmpty())
            {
                label = QString("%1 (%2)").arg(label, territory);
            }
        }

        addLangAction(label, code);
    }

    // Main toolbar
    auto *toolbar = addToolBar(tr("Main Toolbar"));
    toolbar->setMovable(false);
    toolbar->addAction(tr("New Setting"), this, &MainWindow::onAddProfile);
    toolbar->addAction(tr("Edit"), this, &MainWindow::onEditProfile);
    toolbar->addAction(tr("Delete"), this, &MainWindow::onDeleteProfile);
    toolbar->addSeparator();
    m_connectAction = toolbar->addAction(tr("Connect"), this, &MainWindow::onConnectSelected);
    m_disconnectAction = toolbar->addAction(tr("Disconnect"), this, &MainWindow::onDisconnectSelected);
    m_refreshAction = toolbar->addAction(tr("Refresh (F5)"), this, &MainWindow::onRefresh);
    m_refreshAction->setShortcut(QKeySequence::Refresh);

    auto *spacer = new QWidget(toolbar);
    spacer->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    toolbar->addWidget(spacer);

    auto *helpMenu = new QMenu(tr("&Help"), this);
    helpMenu->addAction(tr("About qvpnsmgr..."), this, &MainWindow::showAbout);
    helpMenu->addAction(tr("About Qt..."), this, [this]() { QMessageBox::aboutQt(this); });

    for (auto *menu : {langMenu, helpMenu})
    {
        toolbar->addAction(menu->menuAction());
        if (auto *button = qobject_cast<QToolButton *>(toolbar->widgetForAction(menu->menuAction())))
            button->setPopupMode(QToolButton::InstantPopup);
    }
    toolbar->addSeparator();
    auto *exitAction = toolbar->addAction(tr("E&xit"), this, &QWidget::close);
    exitAction->setShortcut(QKeySequence(Qt::CTRL | Qt::Key_Q));

    // Main horizontal split layout
    auto *splitter = new QSplitter(Qt::Horizontal, this);

    // Left pane: Connection profiles list
    auto *leftWidget = new QWidget();
    auto *leftLayout = new QVBoxLayout(leftWidget);
    leftLayout->setContentsMargins(6, 6, 6, 6);
    leftLayout->addWidget(new QLabel(QString("<b>%1</b>").arg(tr("Connection Settings"))));

    m_profileList = new QListWidget();
    m_profileList->setMinimumWidth(170);
    m_profileList->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_profileList->setTextElideMode(Qt::ElideRight);
    m_profileList->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_profileList, &QListWidget::currentRowChanged,
        this, &MainWindow::onProfileSelectionChanged);
    connect(m_profileList, &QListWidget::itemDoubleClicked, this, &MainWindow::onConnectSelected);
    connect(m_profileList, &QListWidget::customContextMenuRequested, this,
        [this](const QPoint &pos)
        {
            if (!m_profileList->itemAt(pos))
                return;

            const auto *p      = currentProfile();
            const bool isConn  = p && m_sessions.value(p->id).connected;

            QMenu menu(this);
            if (!isConn)
            {
                menu.addAction(m_connectAction);
            }
            else
            {
                menu.addAction(tr("Refresh (F5)"), this, &MainWindow::onRefresh);
                menu.addAction(tr("Disconnect"), this, &MainWindow::onDisconnectSelected);
            }
            menu.addSeparator();
            menu.addAction(tr("Edit"), this, &MainWindow::onEditProfile);
            menu.addAction(tr("Delete"), this, &MainWindow::onDeleteProfile);
            menu.exec(m_profileList->viewport()->mapToGlobal(pos));
        });
    leftLayout->addWidget(m_profileList);

    // Right pane: Server info box + Virtual HUB table + action buttons
    auto *rightWidget = new QWidget();
    auto *rightLayout = new QVBoxLayout(rightWidget);
    rightLayout->setContentsMargins(6, 6, 6, 6);

    auto *infoBox = new QGroupBox(tr("Server Information (GetServerInfo)"));
    auto *infoLayout = new QHBoxLayout(infoBox);
    m_serverSummaryLabel = new QLabel(tr("Not connected (select a connection setting on the left and click Connect)."));
    m_serverSummaryLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_serverSummaryLabel->setWordWrap(true);
    infoLayout->addWidget(m_serverSummaryLabel, 1);

    auto *serverBtnLayout = new QGridLayout();
    m_localBridgeBtn = new QPushButton(tr("Local Bridge Settings..."));
    m_protocolBtn = new QPushButton(tr("VPN Protocol Settings..."));
    m_certDdnsBtn = new QPushButton(tr("Cert, DDNS && VPN Azure..."));
    m_configFileBtn = new QPushButton(tr("Config File..."));
    m_l3SwitchBtn = new QPushButton(tr("Layer 3 Switches..."));
    m_clusterSyslogBtn = new QPushButton(tr("Cluster / Syslog..."));
    m_serverStatusBtn = new QPushButton(tr("Server Status..."));
    m_logViewerBtn = new QPushButton(tr("Log Files..."));
    m_changePwBtn = new QPushButton(tr("Change Admin Password..."));

    m_localBridgeBtn->setEnabled(false);
    m_protocolBtn->setEnabled(false);
    m_certDdnsBtn->setEnabled(false);
    m_configFileBtn->setEnabled(false);
    m_changePwBtn->setEnabled(false);

    connect(m_localBridgeBtn, &QPushButton::clicked, this, &MainWindow::onLocalBridgeSettings);
    connect(m_protocolBtn, &QPushButton::clicked, this, &MainWindow::onProtocolSettings);
    connect(m_certDdnsBtn, &QPushButton::clicked, this, &MainWindow::onCertAndDdnsSettings);
    connect(m_configFileBtn, &QPushButton::clicked, this, &MainWindow::onConfigFileSettings);
    connect(m_l3SwitchBtn, &QPushButton::clicked, this, &MainWindow::onL3SwitchSettings);
    connect(m_clusterSyslogBtn, &QPushButton::clicked,
        this, &MainWindow::onClusterAndSyslogSettings);
    connect(m_serverStatusBtn, &QPushButton::clicked, this, &MainWindow::onServerStatus);
    connect(m_logViewerBtn, &QPushButton::clicked, this, &MainWindow::onLogViewer);
    connect(m_changePwBtn, &QPushButton::clicked, this, &MainWindow::onChangeServerPassword);

    serverBtnLayout->addWidget(m_localBridgeBtn, 0, 0);
    serverBtnLayout->addWidget(m_protocolBtn, 0, 1);
    serverBtnLayout->addWidget(m_certDdnsBtn, 1, 0);
    serverBtnLayout->addWidget(m_configFileBtn, 1, 1);
    serverBtnLayout->addWidget(m_l3SwitchBtn, 2, 0);
    serverBtnLayout->addWidget(m_clusterSyslogBtn, 2, 1);
    serverBtnLayout->addWidget(m_serverStatusBtn, 3, 0);
    serverBtnLayout->addWidget(m_logViewerBtn, 3, 1);
    serverBtnLayout->addWidget(m_changePwBtn, 4, 0, 1, 2);

    infoLayout->addLayout(serverBtnLayout);
    rightLayout->addWidget(infoBox);

    // Virtual HUB header and action buttons
    auto *hubHeaderLayout = new QHBoxLayout();
    auto *hubTitle = new QLabel(QString("<b>%1</b>").arg(tr("Virtual HUBs (EnumHub)")));
    hubTitle->setWordWrap(true);
    hubHeaderLayout->addWidget(hubTitle);
    hubHeaderLayout->addStretch();

    m_manageHubBtn = new QPushButton(tr("Manage Virtual HUB..."));
    m_createHubBtn = new QPushButton(tr("Create Virtual HUB..."));
    m_toggleOnlineBtn = new QPushButton(tr("Toggle Online / Offline"));
    m_exportVpnBtn = new QPushButton(tr("Export .vpn..."));
    m_exportVpnBtn->setToolTip(tr("Generate a SoftEther VPN Client connection file (.vpn) for the selected Virtual HUB."));
    m_deleteHubBtn = new QPushButton(tr("Delete"));

    connect(m_manageHubBtn, &QPushButton::clicked, this, &MainWindow::onManageHub);
    connect(m_createHubBtn, &QPushButton::clicked, this, &MainWindow::onCreateHub);
    connect(m_toggleOnlineBtn, &QPushButton::clicked, this, &MainWindow::onToggleHubOnline);
    connect(m_exportVpnBtn, &QPushButton::clicked, this, &MainWindow::onExportHubVpnFile);
    connect(m_deleteHubBtn, &QPushButton::clicked, this, &MainWindow::onDeleteHub);

    hubHeaderLayout->addWidget(m_manageHubBtn);
    hubHeaderLayout->addWidget(m_createHubBtn);
    hubHeaderLayout->addWidget(m_toggleOnlineBtn);
    hubHeaderLayout->addWidget(m_exportVpnBtn);
    hubHeaderLayout->addWidget(m_deleteHubBtn);
    rightLayout->addLayout(hubHeaderLayout);

    m_hubTable = new QTableWidget(0, 7);
    m_hubTable->setHorizontalHeaderLabels({tr("Virtual HUB Name"), tr("Status"), tr("Type"),
                                           tr("Users"), tr("Groups"), tr("Sessions"), tr("MAC Tables")});
    m_hubTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_hubTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_hubTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_hubTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    connect(m_hubTable, &QTableWidget::itemSelectionChanged, this, &MainWindow::updateActionStates);
    connect(m_hubTable, &QTableWidget::itemDoubleClicked, this, &MainWindow::onManageHub);
    rightLayout->addWidget(m_hubTable);

    splitter->addWidget(leftWidget);
    splitter->addWidget(rightWidget);
    // Keep the profile pane at the user's chosen width when resizing the window.
    splitter->setCollapsible(0, false);
    splitter->setStretchFactor(0, 0);
    splitter->setStretchFactor(1, 1);
    splitter->setSizes({280, width() - 280});
    setCentralWidget(splitter);

    // Confirm unverified first connections and changes to any saved certificate.
    m_client->setCertVerifyCallback(
        [this](const ServerProfile &profile, const QSslCertificate &cert, const QString &sha256,
               bool certificateChanged, bool hostnameMismatch) -> bool
        {
            const QString cn = cert.subjectInfo(QSslCertificate::CommonName).join(", ");
            const QString validTo = cert.expiryDate().toString(Qt::ISODate);

            const bool warn = certificateChanged || hostnameMismatch;
            const QString title = certificateChanged
                ? tr("Warning: Server Certificate Changed!")
                : hostnameMismatch ? tr("Server Certificate Name Mismatch")
                                   : tr("Verify Server Certificate (First Connection)");

            const QString detail = certificateChanged
                ? tr("The certificate for \"%1\" has changed. It may have been renewed, or someone "
                     "may be impersonating the server. Verify the new fingerprint before continuing.").arg(profile.name)
                : tr("Server \"%1\" presented a self-signed (or unverified) certificate.").arg(profile.name);

            QString msg;
            if (certificateChanged || !hostnameMismatch)
                msg += detail + "\n\n";
            if (hostnameMismatch)
                msg += tr("The certificate does not match the server name or IP address \"%1\". Verify the fingerprint before continuing.")
                    .arg(profile.host) + "\n\n";
            msg += tr("Common Name: %1\nExpires: %2").arg(cn.isEmpty() ? tr("(None)") : cn, validTo);
            if (certificateChanged)
                msg += "\n\n" + tr("Saved SHA-256 fingerprint:\n%1").arg(profile.trustedCertSha256);
            msg += "\n\n" + tr("Presented SHA-256 fingerprint:\n%1").arg(sha256);
            msg += "\n\n" + tr("Do you want to trust and save this certificate?");

            QMessageBox dialog(QMessageBox::Warning, title, msg, QMessageBox::Yes | QMessageBox::No, this);
            dialog.setTextFormat(Qt::PlainText);
            dialog.setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
            dialog.setDefaultButton(warn ? QMessageBox::No : QMessageBox::Yes);
            const auto res = dialog.exec();
            auto session = m_sessions.find(profile.id);
            if (res != QMessageBox::Yes && session != m_sessions.end())
                session->certificateRejected = true;
            return res == QMessageBox::Yes;
        });

    // RPC signal connections
    connect(m_client, &SoftEtherRpcClient::trustedFingerprintUpdated, this,
        [this](const QString &profileId, const QString &newSha256)
        {
            if (auto *p = findProfileById(profileId))
            {
                p->trustedCertSha256 = newSha256;
                ProfileStore::saveAll(m_profiles);
                statusBar()->showMessage(tr("Saved server certificate SHA-256 fingerprint."), 4000);
            }
        });

    connect(m_client, &SoftEtherRpcClient::serverPasswordRequired, this,
        [this](const QString &id) { editServerPassword(id, true); });

    connect(m_client, &SoftEtherRpcClient::serverPasswordChanged, this,
        &MainWindow::passwordChanged);

    connect(m_client, &SoftEtherRpcClient::hubOperationSucceeded, this,
        [this](const QString &profileId, const QString &message)
        {
            statusBar()->showMessage(message, 4000);
            if (const auto *p = findProfileById(profileId))
            {
                m_client->fetchEnumHub(*p);
            }
        });

    connect(m_client, &SoftEtherRpcClient::serverInfoReceived, this,
        [this](const QString &profileId, const ServerInfo &info)
        {
            auto session = m_sessions.find(profileId);
            if (session == m_sessions.end())
                return;

            // On initial connection, wait for certificate verification before starting
            // another request. The profile now contains the accepted fingerprint.
            if (!session->connected)
            {
                if (const auto *p = findProfileById(profileId))
                {
                    m_client->fetchCapabilities(*p, info.serverVerInt);
                    m_client->fetchEnumHub(*p);
                }
            }
            session->connected  = true;
            session->serverInfo = info;

            reloadProfileList();
            if (const auto *cur = currentProfile(); cur && cur->id == profileId)
            {
                renderSelectedServerView();
                statusBar()->showMessage(tr("Server information retrieved."), 3000);
            }
            updateActionStates();
        });

    connect(m_client, &SoftEtherRpcClient::capabilitiesReceived, this,
        [this](const QString &id, const ServerCapabilities &caps) {
            auto session = m_sessions.find(id);
            if (session != m_sessions.end() && session->connected)
            {
                session->capabilities = caps;
                updateActionStates();
            }
        });

    connect(m_client, &SoftEtherRpcClient::enumHubReceived, this,
        [this](const QString &profileId, const QList<HubSummary> &hubs)
        {
            auto session = m_sessions.find(profileId);
            if (session == m_sessions.end() || !session->connected)
                return;
            session->hubs = hubs;

            reloadProfileList();
            if (const auto *cur = currentProfile(); cur && cur->id == profileId)
            {
                renderSelectedServerView();
                statusBar()->showMessage(tr("Retrieved %1 virtual HUB(s).").arg(hubs.size()), 3000);
            }
            updateActionStates();
        });

    connect(m_client, &SoftEtherRpcClient::rpcError, this,
        [this](const RpcFailure &failure)
        {
            const auto session = m_sessions.value(failure.profileId);
            if (!session.connected || session.certificateRejected)
            {
                m_client->closeConnection(failure.profileId);
                m_sessions.remove(failure.profileId);
                if (auto *p = findProfileById(failure.profileId))
                    p->adminPassword.clear();
                reloadProfileList();
                renderSelectedServerView();
                updateActionStates();
                // Declining the certificate already explains the handshake failure.
                if (session.certificateRejected)
                {
                    statusBar()->clearMessage();
                    return;
                }
            }
            else if (failure.method == "GetCaps")
            {
                // Optional probe. A missing API must not block otherwise valid RPCs.
                m_sessions[failure.profileId].capabilities = ServerCapabilities{};
                updateActionStates();
                statusBar()->showMessage(tr("Server capabilities unavailable. Restrictions will be checked on use."), 5000);
                return;
            }
            showRpcFailure(failure);
        });

    connect(m_client, &SoftEtherRpcClient::serverStatusReceived,
        this, &MainWindow::showServerStatus);

    m_profiles = ProfileStore::loadAll();
    reloadProfileList();
    if (!m_profiles.isEmpty())
    {
        m_profileList->setCurrentRow(0);
    }
    updateActionStates();
}

// Keep one non-blocking notification for concurrent failures. In particular,
// a HUB refresh can fail many requests before the first alert is dismissed.
void MainWindow::showRpcFailure(const RpcFailure &failure)
{
    const auto *profile = findProfileById(failure.profileId);
    QString target = profile ? profile->name : failure.profileId;
    if (!failure.hub.isEmpty())
        target += " / " + failure.hub;
    const QString detail = tr("%1 — %2\n%3").arg(target, failure.method, failure.message);
    statusBar()->showMessage(rpcFailureSummary(failure), 5000);

    if (!m_errorBox || !m_errorBox->isVisible())
    {
        m_errorDetails = {detail};
        m_errorBox = new QMessageBox(QMessageBox::Critical, tr("Request failed"), {},
                                      QMessageBox::Ok, this);
        m_errorBox->setAttribute(Qt::WA_DeleteOnClose);
        m_errorBox->setTextFormat(Qt::PlainText);
        m_errorBox->setText(detail);
        m_errorBox->setWindowModality(Qt::ApplicationModal);
        m_errorBox->show();
    }
    else if (!m_errorDetails.contains(detail))
    {
        m_errorDetails.append(detail);
        m_errorBox->setInformativeText(tr("%1 requests failed. See details.").arg(m_errorDetails.size()));
        m_errorBox->setDetailedText(m_errorDetails.join("\n\n"));
    }
}

void MainWindow::showAbout()
{
    QDialog about(this);
    about.setWindowTitle(tr("About qvpnsmgr"));
    auto *layout = new QVBoxLayout(&about);
    auto *row = new QHBoxLayout();
    auto *icon = new QLabel();
    icon->setPixmap(windowIcon().pixmap(64, 64));
    row->addWidget(icon, 0, Qt::AlignTop);

#ifdef QT_COPYRIGHT
    const QString qtCopyright = QString::fromUtf8(QT_COPYRIGHT);
#else
    const QString qtCopyright = QStringLiteral("Copyright (C) The Qt Company Ltd. and other contributors.");
#endif
    const QString text = QStringLiteral(
        "<h2>qvpnsmgr v%1</h2>"
        "<p>%2<br>Copyright &copy; 2026 Mitsuyasu Ichimura<br>"
        "<a href=\"LICENSE\">Apache License 2.0</a> · "
        "<a href=\"https://github.com/jg8nid/qvpnsmgr\">%3</a></p>"
        "<p><b>%4</b><br>%5<br>"
        "<a href=\"LICENSES/LGPL-3.0-only.txt\">GNU LGPLv3</a> · "
        "<a href=\"LICENSES/GPL-3.0-only.txt\">GNU GPLv3</a></p>"
        "<p>%6</p>")
        .arg(QCoreApplication::applicationVersion().toHtmlEscaped(),
             tr("SoftEther VPN Server Manager for Qt").toHtmlEscaped(),
             tr("GitHub repository").toHtmlEscaped(),
             tr("qvpnsmgr uses Qt %1 under the GNU LGPLv3.").arg(QString::fromLatin1(qVersion())).toHtmlEscaped(),
             qtCopyright.toHtmlEscaped(),
             tr("You may modify or replace the Qt libraries. Reverse engineering qvpnsmgr is not prohibited, "
                "including when debugging those changes.").toHtmlEscaped());
    auto *details = new QLabel(text);
    details->setWordWrap(true);
    details->setTextInteractionFlags(Qt::TextBrowserInteraction);
    connect(details, &QLabel::linkActivated, &about, [&about](const QString &link)
        {
            if (link.startsWith("https://"))
                QDesktopServices::openUrl(QUrl(link));
            else
                showLicense(&about, link);
        });
    row->addWidget(details);
    layout->addLayout(row);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok);
    connect(buttons, &QDialogButtonBox::accepted, &about, &QDialog::accept);
    layout->addWidget(buttons);
    about.exec();
}

void MainWindow::showLicense(QWidget *parent, const QString &path)
{
    QFile file(":/" + path);
    if (!file.open(QIODevice::ReadOnly))
    {
        QMessageBox::warning(parent, tr("File Error"), file.errorString());
        return;
    }

    QDialog dialog(parent);
    dialog.setWindowTitle(path.section('/', -1));
    auto *layout = new QVBoxLayout(&dialog);
    auto *text = new QPlainTextEdit();
    text->setReadOnly(true);
    text->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    text->setPlainText(QString::fromUtf8(file.readAll()));
    layout->addWidget(text);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    dialog.resize(800, 560);
    dialog.exec();
}

// --- Private View & Selection Helpers ---

void MainWindow::reloadProfileList()
{
    const int savedRow = m_profileList->currentRow();
    m_profileList->blockSignals(true);
    m_profileList->clear();

    const QIcon onlineIcon = makeStatusDotIcon(QColor("#2ecc71"));
    const QIcon offlineIcon = makeStatusDotIcon(QColor("#95a5a6"));

    for (const auto &p : m_profiles)
    {
        const bool isConnected = m_sessions.value(p.id).connected;
        const QString text = isConnected
                                 ? tr("%1 (%2:%3) [Connected]").arg(p.name, p.host).arg(p.port)
                                 : QString("%1 (%2:%3)").arg(p.name, p.host).arg(p.port);
        auto *item = new QListWidgetItem(isConnected ? onlineIcon : offlineIcon, text);
        item->setToolTip(text.toHtmlEscaped().prepend("<qt>").append("</qt>"));
        QFont f = item->font();
        f.setBold(isConnected);
        item->setFont(f);
        m_profileList->addItem(item);
    }

    if (savedRow >= 0 && savedRow < m_profileList->count())
    {
        m_profileList->setCurrentRow(savedRow);
    }
    m_profileList->blockSignals(false);
}

int MainWindow::currentProfileIndex() const
{
    return m_profileList->currentRow();
}

const ServerProfile *MainWindow::currentProfile() const
{
    const int idx = currentProfileIndex();
    if (idx < 0 || idx >= m_profiles.size())
        return nullptr;
    return &m_profiles[idx];
}

ServerProfile *MainWindow::findProfileById(const QString &profileId)
{
    for (auto &p : m_profiles)
    {
        if (p.id == profileId)
            return &p;
    }
    return nullptr;
}

QString MainWindow::selectedHubName() const
{
    const int row = m_hubTable->currentRow();
    if (row < 0)
        return QString();
    auto *item = m_hubTable->item(row, 0);
    return item ? item->text() : QString();
}

bool MainWindow::selectedHubIsOnline() const
{
    const int row = m_hubTable->currentRow();
    if (row < 0)
        return false;
    auto *item = m_hubTable->item(row, 0);
    return item ? item->data(Qt::UserRole).toBool() : false;
}

void MainWindow::renderSelectedServerView()
{
    const auto *p = currentProfile();
    if (!p || !m_sessions.value(p->id).connected)
    {
        m_serverSummaryLabel->setText(
            tr("Not connected (select a connection setting on the left and click Connect)."));
        m_hubTable->setRowCount(0);
        return;
    }

    const auto &session = m_sessions[p->id];
    if (session.serverInfo.has_value())
    {
        const auto &info = *session.serverInfo;
        QString typeStr = tr("Standalone");
        if (info.serverType == 1)
            typeStr = tr("Cluster Controller");
        else if (info.serverType == 2)
            typeStr = tr("Cluster Member");

        m_serverSummaryLabel->setText(tr(
                                          "<b>Product:</b> %1<br>"
                                          "<b>Version:</b> %2 (%3)<br>"
                                          "<b>Host Name:</b> %4 &nbsp;|&nbsp; <b>Server Mode:</b> %5<br>"
                                          "<b>OS:</b> %6 (%7)")
                                          .arg(info.serverProductName.toHtmlEscaped(),
                                               info.serverVersionString.toHtmlEscaped(),
                                               info.serverBuildInfoString.toHtmlEscaped(),
                                               info.serverHostName.toHtmlEscaped(),
                                               typeStr.toHtmlEscaped(),
                                               info.osProductName.toHtmlEscaped(),
                                               info.osVersion.toHtmlEscaped()));
    }
    else
    {
        m_serverSummaryLabel->setText(tr("Querying server..."));
    }

    const auto &hubs = session.hubs;
    m_hubTable->setRowCount(hubs.size());
    for (int row = 0; row < hubs.size(); ++row)
    {
        const auto &h = hubs[row];
        QString hubTypeStr = tr("Standalone");
        if (h.hubType == 1)
            hubTypeStr = tr("Static Virtual HUB");
        else if (h.hubType == 2)
            hubTypeStr = tr("Dynamic Virtual HUB");

        auto *nameItem = new QTableWidgetItem(h.hubName);
        nameItem->setData(Qt::UserRole, h.online);

        m_hubTable->setItem(row, 0, nameItem);
        m_hubTable->setItem(row, 1, new QTableWidgetItem(h.online ? tr("Online") : tr("Offline")));
        m_hubTable->setItem(row, 2, new QTableWidgetItem(hubTypeStr));
        m_hubTable->setItem(row, 3, new QTableWidgetItem(QString::number(h.numUsers)));
        m_hubTable->setItem(row, 4, new QTableWidgetItem(QString::number(h.numGroups)));
        m_hubTable->setItem(row, 5, new QTableWidgetItem(QString::number(h.numSessions)));
        m_hubTable->setItem(row, 6, new QTableWidgetItem(QString::number(h.numMacTables)));
    }
}

void MainWindow::updateActionStates()
{
    const auto *p = currentProfile();
    const bool hasSelection = (p != nullptr);
    const bool connected = hasSelection && m_sessions.value(p->id).connected;
    const bool hubMode = hasSelection && !p->hubName.isEmpty();
    const bool hasHubSelected = !selectedHubName().isEmpty();

    m_connectAction->setEnabled(hasSelection && !m_passwordJobs.contains(p->id) && !m_sessions.contains(p->id));
    m_disconnectAction->setEnabled(connected);
    m_refreshAction->setEnabled(connected);

    const bool capsReady = connected && m_sessions.value(p->id).capabilities.has_value();
    m_manageHubBtn->setEnabled(capsReady && hasHubSelected);
    m_createHubBtn->setEnabled(connected && !hubMode);
    m_toggleOnlineBtn->setEnabled(connected && hasHubSelected);
    m_exportVpnBtn->setEnabled(connected && hasHubSelected);
    m_deleteHubBtn->setEnabled(connected && !hubMode && hasHubSelected);

    m_changePwBtn->setEnabled(connected && !hubMode && !m_passwordJobs.contains(p->id));
    m_localBridgeBtn->setEnabled(connected && !hubMode);
    m_protocolBtn->setEnabled(connected && !hubMode);
    m_certDdnsBtn->setEnabled(connected && !hubMode);
    m_configFileBtn->setEnabled(connected && !hubMode);

    m_l3SwitchBtn->setEnabled(connected && !hubMode);
    m_clusterSyslogBtn->setEnabled(capsReady && !hubMode);
    m_serverStatusBtn->setEnabled(connected);
    m_logViewerBtn->setEnabled(connected && !hubMode);
}

// --- Profile & Connection Management Slots ---

void MainWindow::removePassword(const QString &id)
{
    m_passwordJobs.insert(id);
    updateActionStates();
    PasswordStore::remove(this, id, [this, id](bool ok) {
        m_passwordJobs.remove(id);
        updateActionStates();
        if (!ok)
            QMessageBox::warning(this, tr("Password storage"),
                tr("Could not remove the system keychain entry for profile %1.").arg(id));
    });
}

void MainWindow::passwordChanged(const QString &id, const QString &password)
{
    auto *p = findProfileById(id);
    if (!p)
        return;

    const auto previous = p->passwordMode;
    p->adminPassword = password;
    // The old password is no longer valid, even if the keychain update fails.
    p->passwordMode = password.isEmpty() ? PasswordMode::None : PasswordMode::Prompt;
    ProfileStore::saveAll(m_profiles);
    m_client->fetchServerInfo(*p);
    // During setup the initial serverInfoReceived handler loads the HUBs.
    if (m_sessions.value(id).connected)
        m_client->fetchEnumHub(*p);

    if (!password.isEmpty() && previous != PasswordMode::Prompt && PasswordStore::supported())
    {
        m_passwordJobs.insert(id);
        updateActionStates();
        PasswordStore::write(this, id, password, [this, id](bool ok) {
            m_passwordJobs.remove(id);
            updateActionStates();
            if (ok)
            {
                if (auto *profile = findProfileById(id))
                {
                    profile->passwordMode = PasswordMode::Keychain;
                    ProfileStore::saveAll(m_profiles);
                }
                QMessageBox::information(this, tr("Completed"),
                    tr("Server administrator password changed and local profile updated."));
            }
            else
                QMessageBox::warning(this, tr("Password storage"),
                    tr("The server password changed, but could not be saved. Enter it on the next connection."));
        });
        return;
    }
    if (previous == PasswordMode::Keychain)
        removePassword(id);
    QMessageBox::information(this, tr("Completed"), tr("Server administrator password changed."));
}

void MainWindow::saveProfile(ServerProfile profile)
{
    if (profile.host.isEmpty())
        return;

    const QString id = profile.id;
    const QString password = profile.adminPassword;
    profile.adminPassword.clear();
    const bool replacing = !password.isEmpty();
    auto finish = [this, id, profile, replacing](bool ok) mutable {
        if (replacing)
        {
            setEnabled(true);
            statusBar()->clearMessage();
        }
        auto *old = findProfileById(id);
        if (!ok && old)
        {
            updateActionStates();
            QMessageBox::warning(this, tr("Password storage"),
                tr("Could not save the password. The existing profile was left unchanged."));
            return;
        }
        if (!ok)
            profile.passwordMode = PasswordMode::Prompt;

        const bool forget = old && old->passwordMode == PasswordMode::Keychain &&
                            profile.passwordMode != PasswordMode::Keychain;
        if (old)
        {
            if (replacing || old->passwordMode != profile.passwordMode || old->host != profile.host ||
                old->port != profile.port || old->hubName != profile.hubName ||
                old->trustedCertSha256 != profile.trustedCertSha256)
            {
                m_client->closeConnection(id);
                m_sessions.remove(id);
            }
            else
                profile.adminPassword = old->adminPassword;
            *old = profile;
        }
        else
            m_profiles.append(profile);

        ProfileStore::saveAll(m_profiles);
        reloadProfileList();
        for (int i = 0; i < m_profiles.size(); ++i)
            if (m_profiles[i].id == id)
                m_profileList->setCurrentRow(i);
        renderSelectedServerView();
        updateActionStates();
        if (forget)
            removePassword(id);
        if (!ok)
            QMessageBox::warning(this, tr("Password storage"),
                tr("Could not save the password. You will be asked on each connection."));
    };
    if (replacing)
    {
        // Appending a profile may invalidate references held by other dialogs.
        statusBar()->showMessage(tr("Saving password..."));
        setEnabled(false);
        PasswordStore::write(this, id, password, finish);
    }
    else
        finish(true);
}

void MainWindow::onAddProfile()
{
    ProfileDialog dlg(ServerProfile::createNew(), this);
    if (dlg.exec() == QDialog::Accepted)
        saveProfile(dlg.profile());
}

void MainWindow::onEditProfile()
{
    const auto *p = currentProfile();
    if (!p || m_passwordJobs.contains(p->id) ||
        (m_sessions.contains(p->id) && !m_sessions.value(p->id).connected))
        return;
    ProfileDialog dlg(*p, this);
    if (dlg.exec() == QDialog::Accepted)
        saveProfile(dlg.profile());
}

void MainWindow::onDeleteProfile()
{
    const auto *p = currentProfile();
    if (!p || m_passwordJobs.contains(p->id))
        return;
    const QString id = p->id;
    const bool forget = p->passwordMode == PasswordMode::Keychain;
    if (QMessageBox::question(this, tr("Confirm Delete"),
                              tr("Delete connection setting \"%1\"?").arg(p->name)) != QMessageBox::Yes)
        return;

    m_client->closeConnection(id);
    m_sessions.remove(id);
    m_profiles.removeIf([&id](const ServerProfile &profile) { return profile.id == id; });
    ProfileStore::saveAll(m_profiles);
    reloadProfileList();
    renderSelectedServerView();
    updateActionStates();
    if (forget)
        removePassword(id);
}

void MainWindow::onProfileSelectionChanged()
{
    renderSelectedServerView();
    updateActionStates();
}

void MainWindow::onConnectSelected()
{
    const auto *p = currentProfile();
    if (!p)
        return;
    if (m_sessions.contains(p->id))
    {
        if (m_sessions.value(p->id).connected)
            onRefresh();
        return;
    }

    const QString id = p->id;
    if (m_passwordJobs.contains(id))
        return;
    const auto mode = p->passwordMode;
    const auto name = p->name;
    m_passwordJobs.insert(id);
    updateActionStates();
    auto connectWithPassword = [this, id, name, mode](bool ok, QString password) {
        if (!ok)
        {
            QString label = tr("Administrator password for %1").arg(name);
            if (mode == PasswordMode::Legacy)
                label += "\n" + tr("Migration failed. The old plaintext password remains in the settings.");
            else if (mode == PasswordMode::Keychain)
                label += "\n" + tr("Could not read the saved password.");
            QDialog prompt(this);
            prompt.setWindowTitle(tr("Connect"));
            auto *layout = new QVBoxLayout(&prompt);
            auto *message = new QLabel(label);
            message->setTextFormat(Qt::PlainText);
            layout->addWidget(message);
            auto *edit = new PasswordEdit();
            layout->addWidget(edit);
            auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
            layout->addWidget(buttons);
            connect(buttons, &QDialogButtonBox::accepted, &prompt, &QDialog::accept);
            connect(buttons, &QDialogButtonBox::rejected, &prompt, &QDialog::reject);
            ok = prompt.exec() == QDialog::Accepted;
            if (ok)
                password = edit->text();
        }

        m_passwordJobs.remove(id);
        auto *profile = findProfileById(id);
        if (!ok || !profile)
        {
            updateActionStates();
            return;
        }
        profile->adminPassword = password;
        m_sessions.insert(id, ServerSessionState{});
        updateActionStates();
        statusBar()->showMessage(tr("Connecting to %1...").arg(name));
        m_client->fetchServerInfo(*profile, true);
    };

    if (mode == PasswordMode::Keychain)
        PasswordStore::read(this, id, connectWithPassword);
    else if (mode == PasswordMode::Legacy)
    {
        const QString password = ProfileStore::legacyPassword(id);
        if (password.isEmpty() || !PasswordStore::supported())
            return connectWithPassword(false, {});
        PasswordStore::write(this, id, password, [this, id, password, connectWithPassword](bool ok) {
            if (ok)
            {
                if (auto *profile = findProfileById(id))
                {
                    profile->passwordMode = PasswordMode::Keychain;
                    if (!ProfileStore::saveAll(m_profiles))
                        QMessageBox::warning(this, tr("Password storage"),
                            tr("The password was saved, but the old plaintext copy may still be in the settings."));
                }
            }
            connectWithPassword(ok, ok ? password : QString());
        });
    }
    else
        connectWithPassword(mode == PasswordMode::None, {});
}

void MainWindow::onDisconnectSelected()
{
    const auto *p = currentProfile();
    if (!p || !m_sessions.value(p->id).connected)
        return;

    const QString serverName = p->name;
    const QString id = p->id;
    m_client->closeConnection(id);
    m_sessions.remove(id);
    if (auto *profile = findProfileById(id))
        profile->adminPassword.clear();
    reloadProfileList();
    renderSelectedServerView();
    updateActionStates();
    statusBar()->showMessage(tr("Disconnected from %1.").arg(serverName), 3000);
}

void MainWindow::onRefresh()
{
    const auto *p = currentProfile();
    if (!p)
        return;

    if (!m_sessions.value(p->id).connected)
    {
        onConnectSelected();
        return;
    }

    statusBar()->showMessage(tr("Querying %1...").arg(p->name));
    m_client->fetchServerInfo(*p);
    m_client->fetchEnumHub(*p);
}

// --- Virtual HUB Operation Slots ---

void MainWindow::onCreateHub()
{
    const auto *p = currentProfile();
    if (!p || !m_sessions.value(p->id).connected)
        return;

    QDialog dlg(this);
    dlg.setWindowTitle(tr("Create New Virtual HUB"));
    dlg.resize(400, 200);

    auto *layout = new QVBoxLayout(&dlg);
    auto *form = new QFormLayout();

    auto *hubNameEdit = new QLineEdit();
    hubNameEdit->setPlaceholderText(tr("e.g. VPN-HUB1"));

    auto *hubPwEdit = new PasswordEdit();
    hubPwEdit->setPlaceholderText(tr("Leave blank for no HUB password"));

    auto *maxSessionSpin = new QSpinBox();
    maxSessionSpin->setRange(0, 100000);
    maxSessionSpin->setValue(0);
    maxSessionSpin->setSpecialValueText(tr("0 (Unlimited)"));

    auto *onlineCheck = new QCheckBox(tr("Set Online immediately after creation"));
    onlineCheck->setChecked(true);

    form->addRow(tr("Virtual HUB Name:"), hubNameEdit);
    form->addRow(tr("HUB Admin Password:"), hubPwEdit);
    form->addRow(tr("Max Concurrent Sessions:"), maxSessionSpin);
    form->addRow(QString(), onlineCheck);
    layout->addLayout(form);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    layout->addWidget(buttons);

    if (dlg.exec() != QDialog::Accepted)
        return;

    const QString hubName = hubNameEdit->text().trimmed();
    if (hubName.isEmpty())
    {
        QMessageBox::warning(this, tr("Input Error"), tr("Please enter a Virtual HUB Name."));
        return;
    }

    m_client->createHub(*p, hubName, hubPwEdit->text(), onlineCheck->isChecked(),
                        static_cast<quint32>(maxSessionSpin->value()));
}

void MainWindow::onToggleHubOnline()
{
    const auto *p = currentProfile();
    if (!p || !m_sessions.value(p->id).connected)
        return;

    const QString hubName = selectedHubName();
    if (hubName.isEmpty())
        return;

    const bool nextState = !selectedHubIsOnline();
    m_client->setHubOnline(*p, hubName, nextState);
}

void MainWindow::onDeleteHub()
{
    const auto *p = currentProfile();
    if (!p || !m_sessions.value(p->id).connected)
        return;

    const QString hubName = selectedHubName();
    if (hubName.isEmpty())
        return;

    if (QMessageBox::warning(this, tr("Confirm Virtual HUB Deletion"),
                             tr("Are you sure you want to permanently delete Virtual HUB \"%1\"?\n"
                                "(All users and settings inside this HUB will be lost.)")
                                 .arg(hubName),
                             QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes)
    {
        m_client->deleteHub(*p, hubName);
    }
}

void MainWindow::onManageHub()
{
    const auto *p = currentProfile();
    if (!p || !m_sessions.value(p->id).connected)
        return;

    const QString hubName = selectedHubName();
    if (hubName.isEmpty())
        return;

    const auto caps = m_sessions.value(p->id).capabilities;
    if (!caps)
        return;
    HubManageDialog dlg(m_client, *p, hubName, *caps, this);
    dlg.exec();

    // The user may have rejected a certificate change while the dialog was open.
    if (m_sessions.value(p->id).connected)
        m_client->fetchEnumHub(*p);
}

void MainWindow::onExportHubVpnFile()
{
    const auto *p = currentProfile();
    if (!p || !m_sessions.value(p->id).connected)
        return;

    const QString hubName = selectedHubName();
    if (hubName.isEmpty())
        return;

    QDialog dlg(this);
    dlg.setWindowTitle(tr("Export Client .vpn File - %1").arg(hubName));
    dlg.resize(400, 200);

    auto *layout = new QVBoxLayout(&dlg);
    auto *form = new QFormLayout();

    auto *accEdit = new QLineEdit(QString("%1 (%2)").arg(p->name, hubName), &dlg);
    auto *userEdit = new QLineEdit(&dlg);
    userEdit->setPlaceholderText(tr("Optional VPN client username"));
    auto *checkCertBox = new QCheckBox(tr("Verify Server Certificate on Client"), &dlg);

    form->addRow(tr("Connection Name:"), accEdit);
    form->addRow(tr("Target Virtual HUB:"), new QLabel(QString("<b>%1</b>").arg(hubName.toHtmlEscaped()), &dlg));
    form->addRow(tr("Client Username:"), userEdit);
    form->addRow(QString(), checkCertBox);
    layout->addLayout(form);

    auto *btns = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    connect(btns, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(btns, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    layout->addWidget(btns);

    if (dlg.exec() != QDialog::Accepted)
        return;

    VpnClientExportOptions opts;
    opts.accountName = accEdit->text().trimmed();
    opts.hostName = p->host;
    opts.port = p->port;
    opts.hubName = hubName;
    opts.userName = userEdit->text().trimmed();
    opts.checkServerCert = checkCertBox->isChecked();

    const QString defaultName = QString("%1_%2.vpn").arg(p->host, hubName);
    const QString savePath = QFileDialog::getSaveFileName(
        this,
        tr("Save Client .vpn Connection File"),
        defaultName,
        tr("SoftEther VPN Connection File (*.vpn);;All Files (*)"));
    if (savePath.isEmpty())
        return;

    QFile out(savePath);
    if (!out.open(QIODevice::WriteOnly))
    {
        QMessageBox::critical(this, tr("File Error"), tr("Failed to write file: %1").arg(out.errorString()));
        return;
    }

    out.write(VpnFileCodec::generateVpnFileContent(opts).toUtf8());
    out.close();
    statusBar()->showMessage(tr("Exported client .vpn file to %1").arg(savePath), 5000);
}

// --- Server-Level Administration Dialog Slots ---

void MainWindow::onChangeServerPassword()
{
    const auto *p = currentProfile();
    if (p && m_sessions.value(p->id).connected)
        editServerPassword(p->id, false);
}

void MainWindow::editServerPassword(QString id, bool required)
{
    auto *profile = findProfileById(id);
    if (!profile || !profile->hubName.isEmpty() || !m_sessions.contains(id))
        return;

    QDialog dlg(this);
    dlg.setWindowTitle(required ? tr("Set Server Admin Password") : tr("Change Server Admin Password"));
    // The minimum height of a wrapped QLabel normally only reserves one line.
    // Recalculate it from the actual width, including after a text change.
    class PasswordMessage final : public QLabel
    {
    public:
        PasswordMessage()
        {
            setTextFormat(Qt::PlainText);
            setWordWrap(true);
            setMargin(2);
            setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Minimum);
        }

        void setMessage(const QString &message)
        {
            setText(message);
            updateMessageHeight();
        }

    protected:
        void resizeEvent(QResizeEvent *event) override
        {
            QLabel::resizeEvent(event);
            if (event->size().width() != event->oldSize().width())
                updateMessageHeight();
        }

    private:
        void updateMessageHeight()
        {
            setMinimumHeight(0);
            if (!text().isEmpty())
                setMinimumHeight(heightForWidth(width()));
        }
    };

    dlg.setMinimumWidth(430);
    auto *layout = new QVBoxLayout(&dlg);
    if (required)
    {
        // Use empty credentials for setup so a concurrent change cannot be overwritten.
        profile->adminPassword.clear();
        auto *notice = new PasswordMessage;
        notice->setMessage(tr("No administrator password is set for %1 (%2:%3). "
                                    "Set a password to continue. Cancel to disconnect.")
                                      .arg(profile->name, profile->host).arg(profile->port));
        layout->addWidget(notice);
    }
    auto *form = new QFormLayout();

    auto *pw1 = new PasswordEdit();
    auto *pw2 = new PasswordEdit();

    form->addRow(tr("New Password:"), pw1);
    form->addRow(tr("Confirm Password:"), pw2);
    layout->addLayout(form);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    auto *feedback = new PasswordMessage;
    layout->addWidget(feedback);
    auto validate = [=, this] {
        const auto password = pw1->text();
        QString error;
        if (password.trimmed() != password || password.contains(QChar::Null) ||
            password.contains('\r') || password.contains('\n') || password.toUtf8().size() > 255)
            error = tr("Use at most 255 UTF-8 bytes, without leading or trailing whitespace or line breaks.");
        else if (!pw2->text().isEmpty() && password != pw2->text())
            error = tr("The confirmation password does not match.");
        feedback->setMessage(error);
        buttons->button(QDialogButtonBox::Ok)->setEnabled(error.isEmpty() &&
            (!required || !password.isEmpty()) && password == pw2->text());
    };
    connect(pw1, &QLineEdit::textChanged, &dlg, validate);
    connect(pw2, &QLineEdit::textChanged, &dlg, validate);
    validate();
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    layout->addWidget(buttons);

    if (dlg.exec() != QDialog::Accepted || (required && pw1->text().isEmpty()))
    {
        if (required)
        {
            m_client->closeConnection(id);
            m_sessions.remove(id);
            statusBar()->clearMessage();
            renderSelectedServerView();
            updateActionStates();
        }
        return;
    }

    if (pw1->text().isEmpty() &&
        QMessageBox::warning(this, tr("Warning"),
            tr("Are you sure you want to set an empty password?\nThis is not recommended for security."),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        return;

    profile = findProfileById(id);
    if (profile && m_sessions.contains(id))
        m_client->setServerPassword(*profile, pw1->text());
}

void MainWindow::onLocalBridgeSettings()
{
    const auto *p = currentProfile();
    if (!p || !m_sessions.value(p->id).connected)
        return;

    LocalBridgeDialog dlg(m_client, *p, m_sessions.value(p->id).hubs, this);
    dlg.exec();

    // Refresh HUB summary (session/MAC table counts may change after bridge changes)
    if (m_sessions.value(p->id).connected)
        m_client->fetchEnumHub(*p);
}

void MainWindow::onProtocolSettings()
{
    const auto *p = currentProfile();
    if (!p || !m_sessions.value(p->id).connected)
        return;

    ProtocolSettingsDialog dlg(m_client, *p, m_sessions.value(p->id).hubs, this);
    dlg.exec();
}

void MainWindow::onCertAndDdnsSettings()
{
    const auto *p = currentProfile();
    if (!p || !m_sessions.value(p->id).connected)
        return;

    ServerCertAndDdnsDialog dlg(m_client, *p, this);
    dlg.exec();
}

void MainWindow::onConfigFileSettings()
{
    const auto *p = currentProfile();
    if (!p || !m_sessions.value(p->id).connected)
        return;

    ConfigFileDialog dlg(m_client, *p, this);
    dlg.exec();

    if (!m_sessions.value(p->id).connected)
        return;
    m_client->fetchServerInfo(*p);
    m_client->fetchEnumHub(*p);
}

void MainWindow::onL3SwitchSettings()
{
    const ServerProfile *prof = currentProfile();
    if (!prof || !m_sessions.value(prof->id).connected)
        return;
    L3SwitchDialog dlg(m_client, *prof, m_sessions.value(prof->id).hubs, this);
    dlg.exec();
}

void MainWindow::onClusterAndSyslogSettings()
{
    const ServerProfile *prof = currentProfile();
    if (!prof || !m_sessions.value(prof->id).connected)
        return;
    const auto caps = m_sessions.value(prof->id).capabilities;
    if (!caps)
        return;
    ClusterAndSyslogDialog dlg(m_client, *prof, *caps, this);
    dlg.exec();
}

void MainWindow::onServerStatus()
{
    const auto *prof = currentProfile();
    if (!prof)
        return;
    m_client->fetchServerStatus(*prof);
}

void MainWindow::showServerStatus(const QString &profileId, const ServerStatusInfo &st)
{
    const auto *prof = currentProfile();
    if (!prof || prof->id != profileId)
        return;

    auto formatMiB = [](quint64 bytes) -> QString
    {
        return QString::number(bytes / (1024.0 * 1024.0), 'f', 1) + QStringLiteral(" MiB");
    };

    QStringList lines;
    lines << tr("Server Start Time: %1").arg(st.startTime)
          << tr("Server Current Time: %1").arg(st.currentTime)
          << tr("TCP Connections: %1 (Local: %2, Remote: %3)")
                 .arg(st.numTcpConnections)
                 .arg(st.numTcpConnectionsLocal)
                 .arg(st.numTcpConnectionsRemote)
          << tr("Virtual HUBs: %1 (Standalone: %2, Static: %3, Dynamic: %4)")
                 .arg(st.numHubTotal)
                 .arg(st.numHubStandalone)
                 .arg(st.numHubStatic)
                 .arg(st.numHubDynamic)
          << tr("Active Sessions: %1 (Local: %2, Remote: %3)")
                 .arg(st.numSessionsTotal)
                 .arg(st.numSessionsLocal)
                 .arg(st.numSessionsRemote)
          << tr("Users / Groups: %1 / %2").arg(st.numUsers).arg(st.numGroups)
          << tr("MAC Tables / IP Tables: %1 / %2").arg(st.numMacTables).arg(st.numIpTables)
          << tr("Physical Memory (Used / Total): %1 / %2").arg(formatMiB(st.usedPhys), formatMiB(st.totalPhys))
          << tr("Virtual Memory (Used / Total): %1 / %2").arg(formatMiB(st.usedMemory), formatMiB(st.totalMemory))
          << QStringLiteral("---")
          << tr("Recv Unicast / Broadcast: %1 / %2 bytes").arg(st.recvUnicastBytes).arg(st.recvBroadcastBytes)
          << tr("Send Unicast / Broadcast: %1 / %2 bytes").arg(st.sendUnicastBytes).arg(st.sendBroadcastBytes);

    QMessageBox::information(this, tr("Server Status - %1").arg(prof->name), lines.join(QLatin1Char('\n')));
}

void MainWindow::onLogViewer()
{
    const auto *prof = currentProfile();
    if (!prof)
        return;
    LogViewerDialog dlg(m_client, *prof, this);
    dlg.exec();
}
