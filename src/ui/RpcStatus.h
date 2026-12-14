// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "core/SoftEtherRpcClient.h"
#include <QCoreApplication>
#include <QLabel>
#include <QStringList>

inline QString rpcFailureSummary(const RpcFailure &failure)
{
    return QCoreApplication::translate("RpcStatus", "Request failed (%1).").arg(failure.method);
}

// For screens with no recovery action beyond clearing a pending status.
// The main window owns the detailed notification.
inline void watchRpcStatus(SoftEtherRpcClient *client, const QString &profileId,
                           QLabel *status, const QStringList &methods)
{
    QObject::connect(client, &SoftEtherRpcClient::rpcError, status,
        [profileId, status, methods](const RpcFailure &failure) {
            if (profileId == failure.profileId && methods.contains(failure.method))
                status->setText(rpcFailureSummary(failure));
        });
}
