// SPDX-License-Identifier: Apache-2.0

#include "PasswordStore.h"

#ifdef QVPNSMGR_HAS_QTKEYCHAIN
#include <qt6keychain/keychain.h>

namespace
{
template<class Job, class Callback>
void start(Job *job, const QString &id, QObject *context, Callback done)
{
    job->setKey(id);
    job->setInsecureFallback(false);
    QObject::connect(job, &QKeychain::Job::finished, context, done);
    job->start();
}
}
#endif

namespace PasswordStore
{
#ifdef QVPNSMGR_HAS_QTKEYCHAIN
bool supported() { return true; }

void read(QObject *context, const QString &id, std::function<void(bool, QString)> done)
{
    auto *job = new QKeychain::ReadPasswordJob(QStringLiteral("qvpnsmgr"), context);
    start(job, id, context, [job, done] {
        done(job->error() == QKeychain::NoError, job->textData());
    });
}

void write(QObject *context, const QString &id, const QString &password, std::function<void(bool)> done)
{
    auto *job = new QKeychain::WritePasswordJob(QStringLiteral("qvpnsmgr"), context);
    job->setTextData(password);
    start(job, id, context, [job, done] { done(job->error() == QKeychain::NoError); });
}

void remove(QObject *context, const QString &id, std::function<void(bool)> done)
{
    auto *job = new QKeychain::DeletePasswordJob(QStringLiteral("qvpnsmgr"), context);
    start(job, id, context, [job, done] {
        done(job->error() == QKeychain::NoError || job->error() == QKeychain::EntryNotFound);
    });
}
#else
bool supported() { return false; }
void read(QObject *, const QString &, std::function<void(bool, QString)> done) { done(false, {}); }
void write(QObject *, const QString &, const QString &, std::function<void(bool)> done) { done(false); }
void remove(QObject *, const QString &, std::function<void(bool)> done) { done(false); }
#endif
}
