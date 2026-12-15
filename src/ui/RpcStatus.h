// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "DialogStatus.h"
#include "core/SoftEtherRpcClient.h"
#include <QCoreApplication>
#include <QStringList>

inline QString rpcFailureSummary(const RpcFailure &failure)
{
    return QCoreApplication::translate("RpcStatus", "Request failed (%1).").arg(failure.method);
}

// For screens with no recovery action beyond clearing a pending status.
// The main window owns the detailed notification.
inline void watchRpcStatus(SoftEtherRpcClient *client, const QString &profileId,
                           DialogStatus *status, const QStringList &methods,
                           const QWidget *control = nullptr)
{
    QObject::connect(client, &SoftEtherRpcClient::rpcError, status,
        [profileId, status, methods, control](const RpcFailure &failure) {
            if (profileId == failure.profileId && methods.contains(failure.method))
            {
                status->loaded(failure.method, false);
                status->showMessage(rpcFailureSummary(failure), control);
            }
        });
}
