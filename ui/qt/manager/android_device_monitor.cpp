/** @file
 * ADB device-list notifications.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "android_device_monitor.h"
#include "extcap/androiddump_adb.h"

#include <QHostAddress>
#include <algorithm>
#include <utility>

AndroidDeviceMonitor::AndroidDeviceMonitor(QObject *parent) : QObject(parent)
{
    // Let a burst of USB and authorization events settle before rescanning.
    refreshTimer_.setSingleShot(true);
    refreshTimer_.setInterval(300);
    connect(&refreshTimer_, &QTimer::timeout, this, &AndroidDeviceMonitor::devicesChanged);

    retryTimer_.setSingleShot(true);
    retryTimer_.setInterval(2000);
    connect(&retryTimer_, &QTimer::timeout, this, &AndroidDeviceMonitor::connectToAdb);

    socket_.setReadBufferSize(4 + 0xffff);
    connect(&socket_, &QTcpSocket::connected, this, [this] {
        socket_.write("0012host:track-devices");
    });
    connect(&socket_, &QTcpSocket::readyRead, this, &AndroidDeviceMonitor::readDeviceLists);
    connect(&socket_, &QTcpSocket::disconnected, this, &AndroidDeviceMonitor::connectionLost);
    connect(&socket_, &QTcpSocket::errorOccurred, this, &AndroidDeviceMonitor::connectionLost);
}

AndroidDeviceMonitor::~AndroidDeviceMonitor()
{
    socket_.disconnect(this);
    socket_.abort();
}

void AndroidDeviceMonitor::start()
{
    connectToAdb();
}

void AndroidDeviceMonitor::connectToAdb()
{
    // This also bounds the time allowed for the initial ADB snapshot.
    retryTimer_.start();
    if (socket_.state() != QAbstractSocket::UnconnectedState)
        connectionLost();
    socket_.abort();
    subscribed_ = false;
    // Match androiddump --extcap-interfaces without per-capture arguments.
    socket_.connectToHost(QHostAddress::LocalHost, androiddump_adb_port());
}

void AndroidDeviceMonitor::connectionLost()
{
    // An absent ADB server is an empty snapshot. Reconcile once even if it
    // disappeared between enumeration and the first subscription reply.
    if (!haveSnapshot_ || !devices_.isEmpty()) {
        haveSnapshot_ = true;
        devices_.clear();
        refreshTimer_.start();
    }
    if (!retryTimer_.isActive())
        retryTimer_.start();
}

void AndroidDeviceMonitor::readDeviceLists()
{
    // The ADB smart socket sends OKAY followed by any number of device lists,
    // each prefixed by four hex digits. TCP may split either header or payload.
    if (!subscribed_) {
        if (socket_.bytesAvailable() < 4)
            return;
        if (socket_.read(4) != "OKAY") {
            socket_.abort();
            return;
        }
        subscribed_ = true;
    }

    while (socket_.bytesAvailable() >= 4) {
        bool ok = false;
        const unsigned length = socket_.peek(4).toUInt(&ok, 16);
        if (!ok || length > 0xffff) {
            socket_.abort();
            return;
        }
        if (socket_.bytesAvailable() < 4 + length)
            return;
        socket_.skip(4);
        const auto payload = socket_.read(length).trimmed();
        auto devices = payload.isEmpty() ? QList<QByteArray>() : payload.split('\n');
        std::sort(devices.begin(), devices.end());
        retryTimer_.stop();
        if (!haveSnapshot_ || devices_ != devices) {
            haveSnapshot_ = true;
            devices_ = std::move(devices);
            refreshTimer_.start();
        }
    }
}
