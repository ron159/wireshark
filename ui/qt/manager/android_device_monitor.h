/** @file
 * ADB device-list notifications.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#pragma once

#include <QTcpSocket>
#include <QTimer>

class AndroidDeviceMonitor : public QObject
{
    Q_OBJECT

public:
    explicit AndroidDeviceMonitor(QObject *parent = nullptr);
    ~AndroidDeviceMonitor() override;
    void start();

signals:
    void devicesChanged();

private:
    void connectToAdb();
    void connectionLost();
    void readDeviceLists();

    QTcpSocket socket_;
    QTimer retryTimer_;
    QTimer refreshTimer_;
    QList<QByteArray> devices_;
    bool subscribed_ = false;
    bool haveSnapshot_ = false;
};
