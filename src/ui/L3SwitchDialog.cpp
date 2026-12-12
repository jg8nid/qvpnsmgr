// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Mitsuyasu Ichimura (mitsu@topazium.site)

#include "L3SwitchDialog.h"

#include <QDialogButtonBox>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QMessageBox>
#include <QTabWidget>
#include <QVBoxLayout>

L3SwitchDialog::L3SwitchDialog(SoftEtherRpcClient *client,
                               const ServerProfile &profile,
                               const QList<HubSummary> &hubs,
                               QWidget *parent)
    : QDialog(parent), m_client(client), m_profile(profile), m_hubs(hubs)
{
    setWindowTitle(tr("Virtual Layer 3 Switches - %1").arg(profile.name));
    resize(820, 620);

    auto *mainLayout = new QVBoxLayout(this);

    // --- Top: Virtual L3 Switches ---
    auto *swGroup = new QGroupBox(tr("Virtual Layer 3 Switches"), this);
    auto *swLayout = new QVBoxLayout(swGroup);

    m_switchTable = new QTableWidget(0, 5, this);
    m_switchTable->setHorizontalHeaderLabels({tr("Switch Name"), tr("Status"), tr("Active"), tr("Interfaces"), tr("Routes")});
    m_switchTable->horizontalHeader()->setStretchLastSection(true);
    m_switchTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_switchTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_switchTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_switchTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_switchTable->setMaximumHeight(170);
    swLayout->addWidget(m_switchTable);

    auto *swCtrlLayout = new QHBoxLayout();
    m_newSwitchEdit = new QLineEdit(this);
    m_newSwitchEdit->setPlaceholderText(tr("New L3 Switch Name (e.g. L3SW1)"));
    m_addSwitchBtn = new QPushButton(tr("Create Switch"), this);
    m_startSwitchBtn = new QPushButton(tr("Start"), this);
    m_stopSwitchBtn = new QPushButton(tr("Stop"), this);
    m_delSwitchBtn = new QPushButton(tr("Delete"), this);

    swCtrlLayout->addWidget(m_newSwitchEdit, 1);
    swCtrlLayout->addWidget(m_addSwitchBtn);
    swCtrlLayout->addSpacing(12);
    swCtrlLayout->addWidget(m_startSwitchBtn);
    swCtrlLayout->addWidget(m_stopSwitchBtn);
    swCtrlLayout->addWidget(m_delSwitchBtn);
    swLayout->addLayout(swCtrlLayout);

    mainLayout->addWidget(swGroup);

    // --- Bottom: Tabs for Virtual Interfaces & Routing Table ---
    auto *tabs = new QTabWidget(this);

    // Tab 1: Virtual Interfaces
    auto *ifTab = new QWidget(this);
    auto *ifLayout = new QVBoxLayout(ifTab);

    m_ifTable = new QTableWidget(0, 3, this);
    m_ifTable->setHorizontalHeaderLabels({tr("Virtual HUB"), tr("IP Address"), tr("Subnet Mask")});
    m_ifTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    m_ifTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_ifTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_ifTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    ifLayout->addWidget(m_ifTable);

    auto *ifFormLayout = new QHBoxLayout();
    m_ifHubCombo = new QComboBox(this);
    for (const HubSummary &h : m_hubs)
    {
        m_ifHubCombo->addItem(h.hubName);
    }
    m_ifIpEdit = new QLineEdit(this);
    m_ifIpEdit->setPlaceholderText(QStringLiteral("192.168.1.254"));
    m_ifMaskEdit = new QLineEdit(this);
    m_ifMaskEdit->setPlaceholderText(QStringLiteral("255.255.255.0"));
    m_addIfBtn = new QPushButton(tr("Add Interface"), this);
    m_delIfBtn = new QPushButton(tr("Remove Selected"), this);

    ifFormLayout->addWidget(new QLabel(tr("HUB:"), this));
    ifFormLayout->addWidget(m_ifHubCombo);
    ifFormLayout->addWidget(new QLabel(tr("IP:"), this));
    ifFormLayout->addWidget(m_ifIpEdit);
    ifFormLayout->addWidget(new QLabel(tr("Mask:"), this));
    ifFormLayout->addWidget(m_ifMaskEdit);
    ifFormLayout->addWidget(m_addIfBtn);
    ifFormLayout->addWidget(m_delIfBtn);
    ifLayout->addLayout(ifFormLayout);

    tabs->addTab(ifTab, tr("Virtual Interfaces"));

    // Tab 2: Static Routing Table
    auto *rtTab = new QWidget(this);
    auto *rtLayout = new QVBoxLayout(rtTab);

    m_routeTable = new QTableWidget(0, 4, this);
    m_routeTable->setHorizontalHeaderLabels({tr("Network Address"), tr("Subnet Mask"), tr("Gateway"), tr("Metric")});
    m_routeTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    m_routeTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_routeTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_routeTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    rtLayout->addWidget(m_routeTable);

    auto *rtFormLayout = new QHBoxLayout();
    m_routeNetEdit = new QLineEdit(this);
    m_routeNetEdit->setPlaceholderText(QStringLiteral("10.0.0.0"));
    m_routeMaskEdit = new QLineEdit(this);
    m_routeMaskEdit->setPlaceholderText(QStringLiteral("255.0.0.0"));
    m_routeGwEdit = new QLineEdit(this);
    m_routeGwEdit->setPlaceholderText(QStringLiteral("192.168.1.1"));
    m_routeMetricSpin = new QSpinBox(this);
    m_routeMetricSpin->setRange(1, 9999);
    m_routeMetricSpin->setValue(1);
    m_addRouteBtn = new QPushButton(tr("Add Route"), this);
    m_delRouteBtn = new QPushButton(tr("Remove Selected"), this);

    rtFormLayout->addWidget(new QLabel(tr("Net:"), this));
    rtFormLayout->addWidget(m_routeNetEdit);
    rtFormLayout->addWidget(new QLabel(tr("Mask:"), this));
    rtFormLayout->addWidget(m_routeMaskEdit);
    rtFormLayout->addWidget(new QLabel(tr("GW:"), this));
    rtFormLayout->addWidget(m_routeGwEdit);
    rtFormLayout->addWidget(new QLabel(tr("Metric:"), this));
    rtFormLayout->addWidget(m_routeMetricSpin);
    rtFormLayout->addWidget(m_addRouteBtn);
    rtFormLayout->addWidget(m_delRouteBtn);
    rtLayout->addLayout(rtFormLayout);

    tabs->addTab(rtTab, tr("Static Routing Table"));
    mainLayout->addWidget(tabs, 1);

    // --- Footer ---
    auto *footerLayout = new QHBoxLayout();
    m_statusLabel = new QLabel(tr("Loading L3 switches..."), this);
    auto *buttonBox = new QDialogButtonBox(QDialogButtonBox::Close, this);
    connect(buttonBox, &QDialogButtonBox::rejected, this, &QDialog::accept);
    footerLayout->addWidget(m_statusLabel, 1);
    footerLayout->addWidget(buttonBox);
    mainLayout->addLayout(footerLayout);

    // --- Signal / Slot Wiring ---
    connect(m_switchTable, &QTableWidget::itemSelectionChanged, this, &L3SwitchDialog::onSwitchSelectionChanged);
    connect(m_ifTable, &QTableWidget::itemSelectionChanged, this, &L3SwitchDialog::updateButtonStates);
    connect(m_routeTable, &QTableWidget::itemSelectionChanged, this, &L3SwitchDialog::updateButtonStates);

    connect(m_addSwitchBtn, &QPushButton::clicked, this, &L3SwitchDialog::onAddSwitch);
    connect(m_startSwitchBtn, &QPushButton::clicked, this, &L3SwitchDialog::onStartSwitch);
    connect(m_stopSwitchBtn, &QPushButton::clicked, this, &L3SwitchDialog::onStopSwitch);
    connect(m_delSwitchBtn, &QPushButton::clicked, this, &L3SwitchDialog::onDeleteSwitch);

    connect(m_addIfBtn, &QPushButton::clicked, this, &L3SwitchDialog::onAddInterface);
    connect(m_delIfBtn, &QPushButton::clicked, this, &L3SwitchDialog::onDeleteInterface);

    connect(m_addRouteBtn, &QPushButton::clicked, this, &L3SwitchDialog::onAddRoute);
    connect(m_delRouteBtn, &QPushButton::clicked, this, &L3SwitchDialog::onDeleteRoute);

    connect(m_client, &SoftEtherRpcClient::enumL3SwitchReceived, this,
            [this](const QString &pid, const QList<L3SwitchSummary> &list)
            {
                if (pid != m_profile.id)
                    return;
                const QString prevSel = selectedSwitchName();
                m_switches = list;
                m_switchTable->setRowCount(list.size());
                int restoreRow = -1;
                for (int i = 0; i < list.size(); ++i)
                {
                    const auto &sw = list.at(i);
                    m_switchTable->setItem(i, 0, new QTableWidgetItem(sw.name));
                    m_switchTable->setItem(i, 1, new QTableWidgetItem(sw.online ? tr("Started") : tr("Stopped")));
                    m_switchTable->setItem(i, 2, new QTableWidgetItem(sw.active ? tr("Yes") : tr("No")));
                    m_switchTable->setItem(i, 3, new QTableWidgetItem(QString::number(sw.numInterfaces)));
                    m_switchTable->setItem(i, 4, new QTableWidgetItem(QString::number(sw.numTables)));
                    if (sw.name == prevSel)
                        restoreRow = i;
                }
                if (restoreRow >= 0)
                {
                    m_switchTable->selectRow(restoreRow);
                }
                else if (!list.isEmpty())
                {
                    m_switchTable->selectRow(0);
                }
                else
                {
                    m_ifTable->setRowCount(0);
                    m_routeTable->setRowCount(0);
                }
                m_statusLabel->setText(tr("Loaded %1 L3 switch(es).").arg(list.size()));
                updateButtonStates();
            });

    connect(m_client, &SoftEtherRpcClient::l3SwitchOperationSucceeded, this,
            [this](const QString &pid, const QString &msg)
            {
                if (pid != m_profile.id)
                    return;
                m_statusLabel->setText(msg);
                refreshSwitches();
            });

    connect(m_client, &SoftEtherRpcClient::enumL3IfReceived, this,
            [this](const QString &pid, const QString &swName, const QList<L3IfInfo> &list)
            {
                if (pid != m_profile.id || swName != selectedSwitchName())
                    return;
                m_interfaces = list;
                m_ifTable->setRowCount(list.size());
                for (int i = 0; i < list.size(); ++i)
                {
                    const auto &inf = list.at(i);
                    m_ifTable->setItem(i, 0, new QTableWidgetItem(inf.hubName));
                    m_ifTable->setItem(i, 1, new QTableWidgetItem(inf.ipAddress));
                    m_ifTable->setItem(i, 2, new QTableWidgetItem(inf.subnetMask));
                }
                updateButtonStates();
            });

    connect(m_client, &SoftEtherRpcClient::l3IfOperationSucceeded, this,
            [this](const QString &pid, const QString &swName, const QString &msg)
            {
                if (pid != m_profile.id)
                    return;
                m_statusLabel->setText(msg);
                refreshSwitches();
                if (!swName.isEmpty())
                    m_client->fetchEnumL3If(m_profile, swName);
            });

    connect(m_client, &SoftEtherRpcClient::enumL3TableReceived, this,
            [this](const QString &pid, const QString &swName, const QList<L3TableEntry> &list)
            {
                if (pid != m_profile.id || swName != selectedSwitchName())
                    return;
                m_routes = list;
                m_routeTable->setRowCount(list.size());
                for (int i = 0; i < list.size(); ++i)
                {
                    const auto &rt = list.at(i);
                    m_routeTable->setItem(i, 0, new QTableWidgetItem(rt.networkAddress));
                    m_routeTable->setItem(i, 1, new QTableWidgetItem(rt.subnetMask));
                    m_routeTable->setItem(i, 2, new QTableWidgetItem(rt.gatewayAddress));
                    m_routeTable->setItem(i, 3, new QTableWidgetItem(QString::number(rt.metric)));
                }
                updateButtonStates();
            });

    connect(m_client, &SoftEtherRpcClient::l3TableOperationSucceeded, this,
            [this](const QString &pid, const QString &swName, const QString &msg)
            {
                if (pid != m_profile.id)
                    return;
                m_statusLabel->setText(msg);
                refreshSwitches();
                if (!swName.isEmpty())
                    m_client->fetchEnumL3Table(m_profile, swName);
            });

    connect(m_client, &SoftEtherRpcClient::rpcError, this,
            [this](const QString &pid, const QString &method, const QString &err)
            {
                if (pid != m_profile.id)
                    return;
                if (method.contains(QStringLiteral("L3")))
                {
                    m_statusLabel->setText(tr("Error (%1): %2").arg(method, err));
                }
            });

    updateButtonStates();
    refreshSwitches();
}

void L3SwitchDialog::refreshSwitches()
{
    m_client->fetchEnumL3Switch(m_profile);
}

QString L3SwitchDialog::selectedSwitchName() const
{
    const int row = m_switchTable->currentRow();
    if (row < 0 || row >= m_switches.size())
        return {};
    return m_switches.at(row).name;
}

bool L3SwitchDialog::selectedSwitchOnline() const
{
    const int row = m_switchTable->currentRow();
    if (row < 0 || row >= m_switches.size())
        return false;
    return m_switches.at(row).online;
}

void L3SwitchDialog::onSwitchSelectionChanged()
{
    const QString sw = selectedSwitchName();
    if (sw.isEmpty())
    {
        m_interfaces.clear();
        m_routes.clear();
        m_ifTable->setRowCount(0);
        m_routeTable->setRowCount(0);
    }
    else
    {
        m_client->fetchEnumL3If(m_profile, sw);
        m_client->fetchEnumL3Table(m_profile, sw);
    }
    updateButtonStates();
}

void L3SwitchDialog::updateButtonStates()
{
    const bool hasSw = !selectedSwitchName().isEmpty();
    const bool online = selectedSwitchOnline();

    m_startSwitchBtn->setEnabled(hasSw && !online);
    m_stopSwitchBtn->setEnabled(hasSw && online);
    m_delSwitchBtn->setEnabled(hasSw);

    m_addIfBtn->setEnabled(hasSw && m_ifHubCombo->count() > 0);
    m_delIfBtn->setEnabled(hasSw && m_ifTable->currentRow() >= 0);

    m_addRouteBtn->setEnabled(hasSw);
    m_delRouteBtn->setEnabled(hasSw && m_routeTable->currentRow() >= 0);
}

void L3SwitchDialog::onAddSwitch()
{
    const QString name = m_newSwitchEdit->text().trimmed();
    if (name.isEmpty())
    {
        QMessageBox::warning(this, tr("Validation"), tr("Please enter a name for the new L3 switch."));
        return;
    }
    m_newSwitchEdit->clear();
    m_client->addL3Switch(m_profile, name);
}

void L3SwitchDialog::onDeleteSwitch()
{
    const QString sw = selectedSwitchName();
    if (sw.isEmpty())
        return;
    if (QMessageBox::question(this, tr("Delete L3 Switch"),
                              tr("Delete Layer 3 switch '%1'?").arg(sw)) != QMessageBox::Yes)
    {
        return;
    }
    m_client->deleteL3Switch(m_profile, sw);
}

void L3SwitchDialog::onStartSwitch()
{
    const QString sw = selectedSwitchName();
    if (!sw.isEmpty())
        m_client->startL3Switch(m_profile, sw);
}

void L3SwitchDialog::onStopSwitch()
{
    const QString sw = selectedSwitchName();
    if (!sw.isEmpty())
        m_client->stopL3Switch(m_profile, sw);
}

void L3SwitchDialog::onAddInterface()
{
    const QString sw = selectedSwitchName();
    if (sw.isEmpty())
        return;

    L3IfInfo info;
    info.switchName = sw;
    info.hubName = m_ifHubCombo->currentText();
    info.ipAddress = m_ifIpEdit->text().trimmed();
    info.subnetMask = m_ifMaskEdit->text().trimmed();

    if (info.ipAddress.isEmpty() || info.subnetMask.isEmpty())
    {
        QMessageBox::warning(this, tr("Validation"), tr("Please specify both IP address and subnet mask."));
        return;
    }
    m_client->addL3If(m_profile, info);
}

void L3SwitchDialog::onDeleteInterface()
{
    const QString sw = selectedSwitchName();
    const int row = m_ifTable->currentRow();
    if (sw.isEmpty() || row < 0 || row >= m_interfaces.size())
        return;
    m_client->deleteL3If(m_profile, sw, m_interfaces.at(row).hubName);
}

void L3SwitchDialog::onAddRoute()
{
    const QString sw = selectedSwitchName();
    if (sw.isEmpty())
        return;

    L3TableEntry entry;
    entry.switchName = sw;
    entry.networkAddress = m_routeNetEdit->text().trimmed();
    entry.subnetMask = m_routeMaskEdit->text().trimmed();
    entry.gatewayAddress = m_routeGwEdit->text().trimmed();
    entry.metric = static_cast<quint32>(m_routeMetricSpin->value());

    if (entry.networkAddress.isEmpty() || entry.subnetMask.isEmpty() || entry.gatewayAddress.isEmpty())
    {
        QMessageBox::warning(this, tr("Validation"), tr("Please specify network address, subnet mask, and gateway."));
        return;
    }
    m_client->addL3Table(m_profile, entry);
}

void L3SwitchDialog::onDeleteRoute()
{
    const QString sw = selectedSwitchName();
    const int row = m_routeTable->currentRow();
    if (sw.isEmpty() || row < 0 || row >= m_routes.size())
        return;
    m_client->deleteL3Table(m_profile, m_routes.at(row));
}
