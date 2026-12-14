// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <QString>
#include <functional>

class QObject;

namespace PasswordStore
{
bool supported();
void read(QObject *context, const QString &id, std::function<void(bool, QString)> done);
void write(QObject *context, const QString &id, const QString &password, std::function<void(bool)> done);
void remove(QObject *context, const QString &id, std::function<void(bool)> done);
}
