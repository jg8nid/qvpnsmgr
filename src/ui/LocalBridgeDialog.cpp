// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "LocalBridgeDialog.h"
#include "RpcStatus.h"

#include <QAbstractItemView>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QList>
#include <QMessageBox>
#include <QString>
#include <QVBoxLayout>
#include <QWidget>

LocalBridgeDialog::LocalBridgeDialog(SoftEtherRpcClient *client,
                                     const ServerProfile &profile,
                                     const QList<HubSummary> &hubs,
                                     QWidget *parent)
    : QDialog(parent), m_client(client), m_profile(profile)
{
    setWindowTitle(tr("Local Bridge Settings - %1").arg(m_profile.name));
    resize(760, 480);

    auto *mainLayout = new QVBoxLayout(this);

    // Top section: Existing local bridges
    auto *listHeader = new QHBoxLayout();
    listHeader->addWidget(new QLabel(QString("<b>%1</b>").arg(tr("Configured Local Bridges"))));
    listHeader->addStretch();
    auto *refreshBtn = new QPushButton(tr("Refresh"));
    connect(refreshBtn, &QPushButton::clicked, this, [this, refreshBtn] {
        m_statusLabel->beginLoad({"EnumLocalBridge", "EnumEthernet"}, true, refreshBtn);
        refreshAll();
    });
    listHeader->addWidget(refreshBtn);
    mainLayout->addLayout(listHeader);

    m_bridgeTable = new QTableWidget(0, 4);
    m_bridgeTable->setHorizontalHeaderLabels({tr("Virtual HUB"), tr("LAN Adapter / Device"), tr("Type"), tr("Status")});
    m_bridgeTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_bridgeTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_bridgeTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_bridgeTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_bridgeTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_bridgeTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_bridgeTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    connect(m_bridgeTable, &QTableWidget::itemSelectionChanged,
        this, &LocalBridgeDialog::updateControlStates);
    mainLayout->addWidget(m_bridgeTable);

    auto *tableBtnRow = new QHBoxLayout();
    m_deleteBtn = new QPushButton(tr("Delete Selected Bridge"));
    connect(m_deleteBtn, &QPushButton::clicked, this, &LocalBridgeDialog::onDeleteBridge);
    tableBtnRow->addWidget(m_deleteBtn);
    tableBtnRow->addStretch();
    mainLayout->addLayout(tableBtnRow);

    // Bottom section: Create new local bridge
    auto *addBox = new QGroupBox(tr("Create New Local Bridge"));
    auto *addLayout = new QVBoxLayout(addBox);
    auto *form = new QFormLayout();

    m_hubCombo = new QComboBox();
    for (const auto &h : hubs)
    {
        m_hubCombo->addItem(h.hubName);
    }

    m_nicRadio = new QRadioButton(tr("Bridge with Physical / Virtual LAN Adapter:"));
    m_nicRadio->setChecked(true);
    m_nicCombo = new QComboBox();

    m_tapRadio = new QRadioButton(tr("Create New tap Device (Linux only):"));
    m_tapEdit = new QLineEdit();
    m_tapEdit->setPlaceholderText(tr("e.g. soft (creates tap_soft)"));

    connect(m_nicRadio, &QRadioButton::toggled, this, &LocalBridgeDialog::updateControlStates);
    connect(m_tapRadio, &QRadioButton::toggled, this, &LocalBridgeDialog::updateControlStates);

    form->addRow(tr("Virtual HUB:"), m_hubCombo);
    form->addRow(m_nicRadio, m_nicCombo);
    form->addRow(m_tapRadio, m_tapEdit);
    addLayout->addLayout(form);

    auto *addBtnRow = new QHBoxLayout();
    addBtnRow->addStretch();
    m_addBtn = new QPushButton(tr("Create Local Bridge"));
    connect(m_addBtn, &QPushButton::clicked, this, &LocalBridgeDialog::onAddBridge);
    addBtnRow->addWidget(m_addBtn);
    addLayout->addLayout(addBtnRow);

    mainLayout->addWidget(addBox);

    // Bottom status & close
    auto *bottomRow = new QHBoxLayout();
    m_statusLabel = new DialogStatus(this);
    bottomRow->addWidget(m_statusLabel, 1);
    auto *closeBtn = new QPushButton(tr("Close"));
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    bottomRow->addWidget(closeBtn);
    mainLayout->addLayout(bottomRow);

    // RPC signal connections
    connect(m_client, &SoftEtherRpcClient::enumLocalBridgeReceived, this,
        [this](const QString &profileId, const QList<LocalBridgeInfo> &bridges)
        {
            if (profileId != m_profile.id)
                return;

            m_bridgeTable->setRowCount(bridges.size());
            for (int row = 0; row < bridges.size(); ++row)
            {
                const auto &b = bridges[row];
                const QString typeStr = b.tapMode ? tr("Linux tap Device") : tr("Ethernet Bridge");
                QString statusStr = tr("Offline");
                if (b.online && b.active)
                    statusStr = tr("Operating");
                else if (b.online)
                    statusStr = tr("Error / Inactive");

                m_bridgeTable->setItem(row, 0, new QTableWidgetItem(b.hubName));
                m_bridgeTable->setItem(row, 1, new QTableWidgetItem(b.deviceName));
                m_bridgeTable->setItem(row, 2, new QTableWidgetItem(typeStr));
                m_bridgeTable->setItem(row, 3, new QTableWidgetItem(statusStr));
            }
            updateControlStates();
            m_statusLabel->loaded("EnumLocalBridge");
        });

    connect(m_client, &SoftEtherRpcClient::enumEthernetReceived, this,
        [this](const QString &profileId, const QList<EthernetDevice> &devices)
        {
            if (profileId != m_profile.id)
                return;

            m_statusLabel->loaded("EnumEthernet");
            m_nicCombo->clear();
            for (const auto &d : devices)
            {
                const QString label = (!d.networkConnectionName.isEmpty() && d.networkConnectionName != d.deviceName)
                                          ? QString("%1 (%2)").arg(d.deviceName, d.networkConnectionName)
                                          : d.deviceName;
                m_nicCombo->addItem(label, d.deviceName);
            }
            updateControlStates();
        });

    connect(m_client, &SoftEtherRpcClient::localBridgeOperationSucceeded, this,
        [this](const QString &profileId, const QString &message)
        {
            if (profileId != m_profile.id)
                return;

            m_statusLabel->showMessage(message);
            m_tapEdit->clear();
            m_client->fetchEnumLocalBridge(m_profile);
        });

    watchRpcStatus(m_client, m_profile.id, m_statusLabel,
        {"EnumLocalBridge", "EnumEthernet", "AddLocalBridge", "DeleteLocalBridge"});
    updateControlStates();
    m_statusLabel->beginLoad({"EnumLocalBridge", "EnumEthernet"}, false, refreshBtn);
    refreshAll();
}

// --- Slots ---

void LocalBridgeDialog::refreshAll()
{
    m_client->fetchEnumLocalBridge(m_profile);
    m_client->fetchEnumEthernet(m_profile);
}

void LocalBridgeDialog::updateControlStates()
{
    m_deleteBtn->setEnabled(m_bridgeTable->currentRow() >= 0);

    const bool useNic = m_nicRadio->isChecked();
    m_nicCombo->setEnabled(useNic);
    m_tapEdit->setEnabled(!useNic);

    const bool hasHub = (m_hubCombo->count() > 0);
    const bool hasDevice = useNic ? (m_nicCombo->count() > 0) : true;
    m_addBtn->setEnabled(hasHub && hasDevice);
}

void LocalBridgeDialog::onAddBridge()
{
    const QString hubName = m_hubCombo->currentText().trimmed();
    if (hubName.isEmpty())
        return;

    const bool tapMode = m_tapRadio->isChecked();
    const QString deviceName = tapMode
                                   ? m_tapEdit->text().trimmed()
                                   : m_nicCombo->currentData().toString().trimmed();

    if (deviceName.isEmpty())
    {
        QMessageBox::warning(this, tr("Input Error"),
                             tapMode ? tr("Please enter a tap device name.")
                                     : tr("Please select a LAN adapter."));
        return;
    }

    m_client->addLocalBridge(m_profile, hubName, deviceName, tapMode);
}

void LocalBridgeDialog::onDeleteBridge()
{
    const int row = m_bridgeTable->currentRow();
    if (row < 0)
        return;

    const QString hubName = m_bridgeTable->item(row, 0)->text();
    const QString deviceName = m_bridgeTable->item(row, 1)->text();

    if (QMessageBox::warning(this, tr("Confirm Delete"),
                             tr("Delete local bridge between Virtual HUB \"%1\" and \"%2\"?")
                                 .arg(hubName, deviceName),
                             QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes)
    {
        m_client->deleteLocalBridge(m_profile, hubName, deviceName);
    }
}
