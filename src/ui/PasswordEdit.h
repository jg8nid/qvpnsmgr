// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <QAction>
#include <QLineEdit>
#include <QPainter>
#include <QPainterPath>
#include <QEvent>

class PasswordEdit final : public QLineEdit
{
    Q_OBJECT

public:
    explicit PasswordEdit(QWidget *parent = nullptr) : QLineEdit(parent)
    {
        m_toggle = addAction(QIcon(), TrailingPosition);
        m_toggle->setCheckable(true);
        connect(m_toggle, &QAction::toggled, this, &PasswordEdit::updateVisibility);
        updateVisibility(false);
    }

protected:
    void hideEvent(QHideEvent *event) override
    {
        m_toggle->setChecked(false);
        QLineEdit::hideEvent(event);
    }

    void changeEvent(QEvent *event) override
    {
        QLineEdit::changeEvent(event);
        if (event->type() == QEvent::PaletteChange || event->type() == QEvent::LanguageChange)
            updateVisibility(m_toggle->isChecked());
    }

private:
    void updateVisibility(bool visible)
    {
        setEchoMode(visible ? Normal : Password);
        m_toggle->setText(visible ? tr("Hide password") : tr("Show password"));

        QPixmap eye(48, 48);
        eye.fill(Qt::transparent);
        QPainter painter(&eye);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.setPen(QPen(palette().color(QPalette::Text), 3.5, Qt::SolidLine, Qt::RoundCap));
        painter.drawEllipse(17, 17, 14, 14);
        QPainterPath outline;
        outline.moveTo(3, 24);
        outline.cubicTo(14, 5, 34, 5, 45, 24);
        outline.cubicTo(34, 43, 14, 43, 3, 24);
        painter.drawPath(outline);
        if (visible)
            painter.drawLine(6, 6, 42, 42);
        painter.end();
        m_toggle->setIcon(QIcon(eye));
    }

    QAction *m_toggle;
};
