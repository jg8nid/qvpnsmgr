// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "core/SoftEtherRpcClient.h"
#include <QDialog>

class QTableWidget;
class DialogStatus;

class CrlDialog final : public QDialog
{
    Q_OBJECT
public:
    CrlDialog(SoftEtherRpcClient *client, const ServerProfile &profile, const QString &hub, QWidget *parent);

private:
    void reload(bool manual = false);
    void setPending(const QString &method);
    void editEntry(std::optional<quint32> key, const CrlEntry &entry);
    void updateButtons();

    SoftEtherRpcClient *m_client;
    ServerProfile m_profile;
    QString m_hub;
    QString m_pending;
    QTableWidget *m_table;
    DialogStatus *m_status;
    QPushButton *m_add;
    QPushButton *m_edit;
    QPushButton *m_delete;
    QPushButton *m_refresh;
};
