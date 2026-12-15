// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <QCoreApplication>
#include <QLabel>
#include <QPushButton>
#include <QSet>
#include <QTimer>

// A shared footer for transient notifications and in-progress operations.
class DialogStatus : public QLabel
{
public:
    explicit DialogStatus(QWidget *parent) : QLabel(parent)
    {
        setTextFormat(Qt::PlainText);
        m_timeout.setSingleShot(true);
        connect(&m_timeout, &QTimer::timeout, this, &QLabel::clear);
    }

    // Both QTabWidget and the HUB's QStackedWidget expose this interface.
    template<typename Pages>
    void follow(Pages *pages)
    {
        m_page = pages->currentWidget();
        connect(pages, &Pages::currentChanged, this, [this, pages] {
            m_page = pages->currentWidget();
            m_displayLoad = false;
            m_timeout.stop();
            clear();
        });
    }

    // Pass a control on the originating page for asynchronous replies.
    void showMessage(const QString &message, const QWidget *control = nullptr)
    {
        if (control && m_page && control != m_page && !m_page->isAncestorOf(control))
            return;
        m_displayLoad = false;
        setText(message);
        m_timeout.start(5000);
    }

    void showProgress(const QString &message)
    {
        m_timeout.stop();
        m_displayLoad = false;
        setText(message);
    }

    void finishProgress(const QString &message)
    {
        if (!m_timeout.isActive() && text() == message)
            clear();
    }

    // Track the entire batch even when a tab change or a newer notification
    // has dismissed its progress text. Only a manual refresh announces success.
    void beginLoad(const QSet<QString> &methods, bool manual, QPushButton *refresh = nullptr)
    {
        m_pending = methods;
        m_refresh = refresh;
        if (m_refresh)
            m_refresh->setEnabled(false);
        showProgress(manual ? QCoreApplication::translate("DialogStatus", "Refreshing...")
                            : QCoreApplication::translate("DialogStatus", "Loading..."));
        m_manual = manual;
        m_displayLoad = true;
    }

    void loaded(const QString &method, bool success = true)
    {
        if (!m_pending.remove(method))
            return;
        if (!success)
            m_manual = false;
        if (!m_pending.isEmpty())
            return;
        if (m_refresh)
            m_refresh->setEnabled(true);
        if (!m_displayLoad)
            return;
        m_displayLoad = false;
        if (m_manual)
            showMessage(QCoreApplication::translate("DialogStatus", "Refresh complete."));
        else
            clear();
    }

private:
    QSet<QString> m_pending;
    QPushButton *m_refresh = nullptr;
    bool m_manual = false;
    bool m_displayLoad = false;
    QTimer m_timeout;
    QWidget *m_page = nullptr;
};
