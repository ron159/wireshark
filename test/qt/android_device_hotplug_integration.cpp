/* Android extcap integration regression. SPDX-License-Identifier: GPL-2.0-or-later */
#define main wireshark_application_main
#include "ui/qt/main.cpp"
#undef main

#include "ui/qt/extcap_options_dialog.h"
#include "ui/qt/models/interface_tree_cache_model.h"

#include <QDialogButtonBox>
#include <QElapsedTimer>
#include <QFile>
#include <QPushButton>
#include <QSaveFile>
#include <QThread>
#include <QTimer>

#include <functional>
#include <memory>

namespace {
bool waitUntil(const std::function<bool()> &ready, int timeout = 8000)
{
    QElapsedTimer timer;
    timer.start();
    while (!ready() && timer.elapsed() < timeout) {
        QCoreApplication::processEvents();
        QThread::msleep(10);
    }
    return ready();
}

bool expect(bool ok, const char *message)
{
    fprintf(stderr, "%s: %s\n", ok ? "PASS" : "FAIL", message);
    return ok;
}

void setDevices(const char *devices)
{
    QSaveFile file(qEnvironmentVariable("WS_ANDROID_HOTPLUG_DEVICES"));
    if (!file.open(QIODevice::WriteOnly) || file.write(devices) == -1 || !file.commit())
        qFatal("Could not update fake ADB inventory");
}

QModelIndex filterIndex(InterfaceTreeCacheModel &model, const QString &name)
{
    for (int row = 0; row < model.rowCount(); ++row) {
        if (model.index(row, IFTREE_COL_NAME).data().toString() == name)
            return model.index(row, IFTREE_COL_CAPTURE_FILTER);
    }
    return {};
}

void run()
{
    if (!mainApp || !mainApp->isInitialized() || !mainApp->mainWindow()) {
        QTimer::singleShot(50, run);
        return;
    }
    auto *window = static_cast<WiresharkMainWindow *>(mainApp->mainWindow());
    auto *manager = window->interfaceListManager();
    if (!expect(waitUntil([&] { return !manager->currentInterfaceNames().isEmpty(); }),
                "startup interface scan completed")) {
        QCoreApplication::exit(1);
        return;
    }

    QString first = QStringLiteral("android-tcpdump-wlan0-PHONE_A");
    const auto second = QStringLiteral("android-tcpdump-wlan0-PHONE_B");
    const auto has = [manager](const QString &name) { return manager->currentInterfaceNames().contains(name); };

    setDevices("PHONE_A\tdevice\n");
    if (!expect(waitUntil([&] { return has(first); }), "first Android tcpdump interface appears")) {
        QCoreApplication::exit(1);
        return;
    }
    std::unique_ptr<ExtcapOptionsDialog> options(ExtcapOptionsDialog::createForDevice(first, false, window));
    if (!expect(options != nullptr, "the Android interface has capture options")) {
        QCoreApplication::exit(1);
        return;
    }
    InterfaceTreeCacheModel cache(window);
    const auto firstFilter = filterIndex(cache, first);
    bool ok = expect(cache.setData(firstFilter, QStringLiteral("tcp"), Qt::EditRole),
                     "capture options stage a filter for the first phone");
    if (!ok) {
        QCoreApplication::exit(1);
        return;
    }

    for (unsigned row = 0; row < global_capture_opts.all_ifaces->len; ++row) {
        auto &device = g_array_index(global_capture_opts.all_ifaces, interface_t, row);
        device.selected = row == static_cast<unsigned>(firstFilter.row());
    }
    global_capture_opts.num_selected = 1;
    collect_ifaces(&global_capture_opts);

    auto *session = window->captureSession();
    if (!expect(window->startCaptureSession() && waitUntil([session] {
            return session->state == CAPTURE_RUNNING && session->count > 0;
        }), "live Android tcpdump capture receives packets")) {
        if (session->state != CAPTURE_STOPPED)
            capture_stop(session);
        QCoreApplication::exit(1);
        return;
    }
    setDevices("PHONE_B\tunauthorized\n");
    ok &= expect(!waitUntil([&] { return !has(first) || has(second) || session->state != CAPTURE_RUNNING; }, 1200),
                     "active capture defers interface refresh");
    if (session->state != CAPTURE_STOPPED)
        capture_stop(session);
    ok &= expect(waitUntil([&] { return session->state == CAPTURE_STOPPED && !has(first) && !has(second); }),
                 "unplugged and unauthorized devices are absent");
    const auto *buttons = options->findChild<QDialogButtonBox *>();
    ok &= expect(buttons && !buttons->button(QDialogButtonBox::Ok)->isEnabled() &&
                 !buttons->button(QDialogButtonBox::Save)->isEnabled(),
                 "removed interface cannot be started or saved from its options dialog");

    setDevices("PHONE_B\tdevice\n");
    ok &= expect(waitUntil([&] { return has(second) && !has(first); }),
                 "authorizing the replacement phone exposes its tcpdump interface");
    const auto secondFilter = filterIndex(cache, second);
    ok &= expect(secondFilter.isValid() && secondFilter.data(Qt::EditRole).toString() != "tcp",
                 "replacement phone does not inherit the staged filter");

    const auto offlinePath = qEnvironmentVariable("WS_ANDROID_HOTPLUG_DEVICES") + ".offline";
    QFile offline(offlinePath);
    if (!offline.open(QIODevice::WriteOnly))
        qFatal("Could not take fake ADB offline");
    offline.close();
    ok &= expect(waitUntil([&] { return !has(second); }), "losing the ADB connection removes stale interfaces");
    if (!offline.remove())
        qFatal("Could not bring fake ADB online");
    ok &= expect(waitUntil([&] { return has(second); }), "the monitor reconnects after the ADB server returns");

    setDevices("PHONE_A\tdevice\nPHONE_B\tdevice\n");
    ok &= expect(waitUntil([&] { return has(first) && has(second); }) &&
                 filterIndex(cache, first).data(Qt::EditRole).toString() == "tcp",
                 "the staged filter stays with the original phone after it returns");
    setDevices("");
    ok &= expect(waitUntil([&] { return !has(first) && !has(second); }), "all Android interfaces disappear on unplug");
    setDevices("PHONE_B\tdevice\n");
    ok &= expect(waitUntil([&] { return has(second); }), "Wireshark can exit with a connected Android device");
    QCoreApplication::exit(ok ? 0 : 1);
}

void schedule()
{
    QTimer::singleShot(0, run);
}
}

Q_COREAPP_STARTUP_FUNCTION(schedule)
int main(int argc, char **argv) { return wireshark_application_main(argc, argv); }
