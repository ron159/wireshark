/* SPDX-License-Identifier: GPL-2.0-or-later */
#pragma once

#include <QWidget>

class QAction;
class QCheckBox;
class QLabel;
class QPushButton;
class QShortcut;
class QToolButton;
class PacketListPane;
class WiresharkMainWindow;

class PacketTimeRange : public QWidget
{
    Q_OBJECT
public:
    PacketTimeRange(WiresharkMainWindow *window, PacketListPane *pane);

protected:
    bool eventFilter(QObject *watched, QEvent *event) override;

private:
    void selectEndpoint(quint32 frame);
    void stopPicking();
    void clearRange();
    void updateControls();
    void restore();

    WiresharkMainWindow *window_;
    QAction *pick_, *undo_;
    QShortcut *escape_;
    QCheckBox *keep_;
    QLabel *prompt_;
    QPushButton *button_;
    QToolButton *dismiss_;
    quint32 pressed_ = 0, first_ = 0;
    QPoint position_;
    QString original_, applied_, rangeLabel_;
};
