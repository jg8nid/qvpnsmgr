// SPDX-License-Identifier: Apache-2.0

#include "CrlDialog.h"
#include "DialogStatus.h"

#include <QCryptographicHash>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QTableWidget>
#include <QVBoxLayout>

namespace
{
QString hexText(const QByteArray &data)
{
    return QString::fromLatin1(data.toHex(':').toUpper());
}

bool parseHex(QString text, QByteArray &bytes, int digestLength = 0)
{
    text = text.trimmed();
    if (text.isEmpty())
    {
        bytes.clear();
        return true;
    }
    static const QRegularExpression hex("^[0-9A-Fa-f]{2}(?:[: -]?[0-9A-Fa-f]{2})*$");
    if (!hex.match(text).hasMatch())
        return false;
    bytes = QByteArray::fromHex(text.toLatin1());
    // SoftEther treats all-zero digests as absent.
    return !digestLength || (bytes.size() == digestLength && bytes != QByteArray(digestLength, 0));
}
}

CrlDialog::CrlDialog(SoftEtherRpcClient *client, const ServerProfile &profile,
                     const QString &hub, QWidget *parent)
    : QDialog(parent), m_client(client), m_profile(profile), m_hub(hub)
{
    setWindowTitle(tr("Certificate Revocation List - %1").arg(hub));
    resize(760, 460);
    auto *layout = new QVBoxLayout(this);
    m_table = new QTableWidget(0, 1);
    m_table->setHorizontalHeaderLabels({tr("Revocation criteria")});
    m_table->horizontalHeader()->setStretchLastSection(true);
    m_table->verticalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    layout->addWidget(m_table);
    m_status = new DialogStatus(this);
    layout->addWidget(m_status);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    m_add = buttons->addButton(tr("Add..."), QDialogButtonBox::ActionRole);
    m_edit = buttons->addButton(tr("Edit..."), QDialogButtonBox::ActionRole);
    m_delete = buttons->addButton(tr("Delete"), QDialogButtonBox::ActionRole);
    m_refresh = buttons->addButton(tr("Refresh"), QDialogButtonBox::ActionRole);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(m_refresh, &QPushButton::clicked, this, [this] { reload(true); });
    connect(m_table, &QTableWidget::itemSelectionChanged, this, &CrlDialog::updateButtons);
    connect(m_table, &QTableWidget::cellDoubleClicked, m_edit, &QPushButton::click);
    connect(m_add, &QPushButton::clicked, this, [this] { editEntry(std::nullopt, {}); });
    connect(m_edit, &QPushButton::clicked, this, [this] {
        const auto key = m_table->currentItem()->data(Qt::UserRole).toUInt();
        setPending("GetCrl");
        m_client->fetchCrl(m_profile, m_hub, key);
    });
    connect(m_delete, &QPushButton::clicked, this, [this] {
        const auto *item = m_table->currentItem();
        const auto key = item->data(Qt::UserRole).toUInt();
        QMessageBox confirm(QMessageBox::Warning, tr("Delete revocation rule"),
            tr("Delete this rule? Certificates blocked only by this rule will be allowed again."),
            QMessageBox::Yes | QMessageBox::No, this);
        confirm.setTextFormat(Qt::PlainText);
        confirm.setInformativeText(item->text());
        confirm.setDefaultButton(QMessageBox::No);
        if (confirm.exec() == QMessageBox::Yes)
        {
            setPending("DelCrl");
            m_client->deleteCrl(m_profile, m_hub, key);
        }
    });

    connect(client, &SoftEtherRpcClient::crlListReceived, this,
        [this](const QString &id, const QString &hubName, const QList<CrlSummary> &entries) {
            if (id != m_profile.id || hubName != m_hub || m_pending != "EnumCrl")
                return;
            for (const auto &entry : entries)
            {
                auto *item = new QTableWidgetItem(entry.description);
                item->setData(Qt::UserRole, entry.key);
                const int row = m_table->rowCount();
                m_table->insertRow(row);
                m_table->setItem(row, 0, item);
            }
            setPending({});
            m_status->loaded("EnumCrl");
        });
    connect(client, &SoftEtherRpcClient::crlReceived, this,
        [this](const QString &id, const QString &hubName, quint32 key, const CrlEntry &entry) {
            if (id != m_profile.id || hubName != m_hub || m_pending != "GetCrl")
                return;
            setPending({});
            editEntry(key, entry);
        });
    connect(client, &SoftEtherRpcClient::crlChanged, this,
        [this](const QString &id, const QString &hubName) {
            // SetCrl replaces the server object, so its key may change.
            if (id == m_profile.id && hubName == m_hub)
            {
                reload();
                m_status->showMessage(tr("Revocation rules updated."));
            }
        });
    connect(client, &SoftEtherRpcClient::rpcError, this,
        [this](const RpcFailure &failure)
        {
            if (failure.profileId == m_profile.id && failure.hub == m_hub && failure.method == m_pending)
            {
                setPending({});
                m_status->loaded(failure.method, false);
                m_status->showMessage(tr("Request failed. Refresh the list and try again."));
            }
        });
    reload();
}

void CrlDialog::reload(bool manual)
{
    m_status->beginLoad({"EnumCrl"}, manual);
    setPending("EnumCrl");
    m_table->setRowCount(0);
    m_client->fetchCrlList(m_profile, m_hub);
}

void CrlDialog::setPending(const QString &method)
{
    m_pending = method;
    if (method.isEmpty())
        m_status->finishProgress(tr("Working..."));
    else if (method != "EnumCrl")
        m_status->showProgress(tr("Working..."));
    updateButtons();
}

void CrlDialog::updateButtons()
{
    const bool ready = m_pending.isEmpty();
    const bool selected = ready && m_table->currentItem() && m_table->currentItem()->isSelected();
    m_refresh->setEnabled(ready);
    m_add->setEnabled(ready);
    m_edit->setEnabled(selected);
    m_delete->setEnabled(selected);
}

void CrlDialog::editEntry(std::optional<quint32> key, const CrlEntry &entry)
{
    QDialog editor(this);
    editor.setWindowTitle(key ? tr("Edit revocation rule") : tr("Add revocation rule"));
    editor.resize(650, 420);
    auto *layout = new QVBoxLayout(&editor);
    auto *hint = new QLabel(tr("Certificates matching all filled fields will be rejected. Leave unused fields blank."));
    hint->setWordWrap(true);
    layout->addWidget(hint);
    auto *load = new QPushButton(tr("Fill from certificate..."));
    layout->addWidget(load, 0, Qt::AlignLeft);
    auto *form = new QFormLayout;
    layout->addLayout(form);
    const auto field = [form](const QString &label, const QString &value) {
        auto *edit = new QLineEdit(value);
        form->addRow(label, edit);
        return edit;
    };
    auto *cn = field(tr("Common name (CN)"), entry.commonName);
    auto *org = field(tr("Organization (O)"), entry.organization);
    auto *unit = field(tr("Organizational unit (OU)"), entry.unit);
    auto *country = field(tr("Country (C)"), entry.country);
    auto *state = field(tr("State or province (ST)"), entry.state);
    auto *locality = field(tr("Locality (L)"), entry.locality);
    auto *serial = field(tr("Serial number (hex)"), hexText(entry.serial));
    auto *md5 = field(tr("MD5 fingerprint"), hexText(entry.md5));
    auto *sha1 = field(tr("SHA-1 fingerprint"), hexText(entry.sha1));
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &editor, &QDialog::reject);
    connect(load, &QPushButton::clicked, &editor, [&] {
        const QString path = QFileDialog::getOpenFileName(&editor, tr("Select certificate"), {},
            tr("Certificates (*.crt *.cer *.pem *.der);;All files (*)"));
        if (path.isEmpty())
            return;
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly))
        {
            QMessageBox::warning(&editor, editor.windowTitle(), file.errorString());
            return;
        }
        const auto data = file.readAll();
        auto certs = QSslCertificate::fromData(data, QSsl::Pem);
        if (certs.isEmpty())
            certs = QSslCertificate::fromData(data, QSsl::Der);
        if (certs.size() != 1 || certs.first().isNull())
        {
            QMessageBox::warning(&editor, editor.windowTitle(), tr("Select a file containing exactly one certificate."));
            return;
        }
        const auto &cert = certs.first();
        cn->setText(cert.subjectInfo(QSslCertificate::CommonName).value(0));
        org->setText(cert.subjectInfo(QSslCertificate::Organization).value(0));
        unit->setText(cert.subjectInfo(QSslCertificate::OrganizationalUnitName).value(0));
        country->setText(cert.subjectInfo(QSslCertificate::CountryName).value(0));
        state->setText(cert.subjectInfo(QSslCertificate::StateOrProvinceName).value(0));
        locality->setText(cert.subjectInfo(QSslCertificate::LocalityName).value(0));
        serial->setText(QString::fromLatin1(cert.serialNumber()));
        md5->setText(hexText(cert.digest(QCryptographicHash::Md5)));
        sha1->setText(hexText(cert.digest(QCryptographicHash::Sha1)));
    });

    CrlEntry updated;
    connect(buttons, &QDialogButtonBox::accepted, &editor, [&] {
        updated.commonName = cn->text().trimmed();
        updated.organization = org->text().trimmed();
        updated.unit = unit->text().trimmed();
        updated.country = country->text().trimmed();
        updated.state = state->text().trimmed();
        updated.locality = locality->text().trimmed();
        if (!parseHex(serial->text(), updated.serial) || !parseHex(md5->text(), updated.md5, 16) ||
            !parseHex(sha1->text(), updated.sha1, 20))
        {
            QMessageBox::warning(&editor, editor.windowTitle(),
                tr("Enter hexadecimal byte pairs. MD5 requires 16 bytes and SHA-1 requires 20. All-zero fingerprints are invalid."));
            return;
        }
        if (updated.commonName.isEmpty() && updated.organization.isEmpty() && updated.unit.isEmpty() &&
            updated.country.isEmpty() && updated.state.isEmpty() && updated.locality.isEmpty() &&
            updated.serial.isEmpty() && updated.md5.isEmpty() && updated.sha1.isEmpty())
        {
            QMessageBox::warning(&editor, editor.windowTitle(), tr("Specify at least one revocation criterion."));
            return;
        }
        editor.accept();
    });
    if (editor.exec() == QDialog::Accepted)
    {
        setPending(key ? "SetCrl" : "AddCrl");
        m_client->saveCrl(m_profile, m_hub, updated, key);
    }
}
