/* SPDX-License-Identifier: GPL-2.0-or-later */
#define main wireshark_application_main
#include "ui/qt/main.cpp"
#undef main

#include "ui/qt/anettrace_controller.h"
#include "ui/qt/packet_list.h"
#include <epan/column.h>
#include <QDir>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QElapsedTimer>
#include <QMimeData>
#include <QHostAddress>
#include <QTimer>

namespace {
void require(bool result, const char *message)
{
    if (!result) qFatal("%s", message);
}

int column()
{
    int found = -1;
    for (unsigned i = 0; i < prefs.num_cols; ++i) {
        if (get_column_format(i) != COL_CUSTOM || g_strcmp0(get_column_custom_fields(i), "anettrace.thread")) continue;
        require(found == -1, "Do not create duplicate columns");
        found = static_cast<int>(i);
    }
    return found;
}

void run()
{
    auto *cf = CaptureFile::globalCapFile();
    if (!mainApp || !mainApp->isInitialized() || !cf->current_frame) {
        QTimer::singleShot(20, run);
        return;
    }
    const bool metadata = qgetenv("WS_ANET_CASE") == "metadata";
    const bool synthetic = metadata || qgetenv("WS_ANET_CASE") == "synthetic";
    const auto trace = qEnvironmentVariable("WS_ANET_TRACE");
    const auto folder = QDir(qEnvironmentVariable("WS_ANET_FIXTURES"));
    auto *window = qobject_cast<WiresharkMainWindow *>(mainApp->mainWindow());
    require(window != nullptr, "Main window");
    auto *controller = window->findChild<AnetTraceController *>();
    auto *packets = window->findChild<PacketList *>();
    auto *remove = window->findChild<QAction *>("actionRemoveAnetTrace");
    auto *open = window->findChild<QAction *>("actionAttachAnetTrace");
    require(controller && packets && remove && open && open->isEnabled(), "AnetTrace menu with a loaded capture");
    const auto name = window->captureFile()->filePath();
    const unsigned columns = prefs.num_cols;
    bool finished = false, ok = false;
    QObject::connect(controller, &AnetTraceController::importFinished, window, [&](bool success, const QString &summary) {
        fprintf(stderr, "AnetTrace %s: %s\n", success ? "attached" : "rejected", qPrintable(summary));
        finished = true;
        ok = success;
    });
    auto drop = [&](const QString &path) {
        finished = false;
        QMimeData mime;
        mime.setUrls({QUrl::fromLocalFile(path)});
#if QT_VERSION >= QT_VERSION_CHECK(6, 12, 0)
        QDragEnterEvent enter(QPointF(150, 180), Qt::CopyAction, &mime, Qt::LeftButton, Qt::NoModifier);
#else
        QDragEnterEvent enter(QPoint(150, 180), Qt::CopyAction, &mime, Qt::LeftButton, Qt::NoModifier);
#endif
        QApplication::sendEvent(window, &enter);
        require(enter.isAccepted(), "Accept drag over the capture");
        QDropEvent event(QPointF(150, 180), Qt::CopyAction, &mime, Qt::LeftButton, Qt::NoModifier);
        QApplication::sendEvent(window, &event);
        require(event.isAccepted(), "Accept drop over the capture");
    };
    auto wait = [&](bool expected) {
        QElapsedTimer timer;
        timer.start();
        while (!finished && timer.elapsed() < 15000) QCoreApplication::processEvents();
        QCoreApplication::processEvents();
        require(finished && ok == expected, "Unexpected import result");
        require(name == window->captureFile()->filePath(), "Trace must not replace the packet dump");
    };
    auto filter = [&](const QString &text) {
        window->setDisplayFilter(text, FilterAction::ActionApply, FilterAction::ActionTypePlain);
        for (int i = 0; i < 3; ++i) QCoreApplication::processEvents();
    };
    auto label = [&](int row) { return packets->model()->index(row, column()).data().toString(); };
    drop(trace);
    wait(true);
    require(column() >= 0 && prefs.num_cols == columns + 1 && !packets->isColumnHidden(column()) &&
            cf->displayed_count == 3 && cf->dfilter && QString::fromUtf8(cf->dfilter) == "frame.number <= 3",
            "Add a single visible column and keep the initial display filter");
    require(remove->isEnabled(), "Detach action should become available");
    filter({});
    require(cf->displayed_count == cf->count, "Reveal all frames for verification");
    if (synthetic) {
        if (metadata) {
            filter("anettrace.pid == 999");
            require(cf->displayed_count == cf->count, "The pcapng metadata plugin still owns the packet PID");
            filter("anettrace.pid == 800");
            require(!cf->displayed_count, "Trace process IDs must not leak into the packet PID field");
            filter({});
        }
        for (int row = 0; row < 4; ++row)
            require(label(row) == "RenderLoop (811)", "Follow syscall to the parent application thread in both directions");
        require(label(4) == "NextConnection (822)" && label(5) == label(4),
                "Separate reused five-tuples by packet time and TCP stream");
        require(label(6) == "? UdpReceiver (833)" && label(7) == label(6),
                "Separate UDP from TCP and mark unconfirmed context on mapped IPv4");
        require(label(8).isEmpty() && label(9).isEmpty() && label(10).isEmpty(),
                "Do not guess unrelated flows, kernel threads, or missing parents");
        for (const auto &file : {"broken.pftrace", "invalid.pftrace", "different-time.pftrace", "missing-clock.pftrace"}) {
            drop(folder.filePath(file));
            wait(false);
            require(label(0) == "RenderLoop (811)" && prefs.num_cols == columns + 1, "Failed replacement is atomic");
        }
        drop(trace);
        remove->trigger();
        require(open->isEnabled() && label(0) == "RenderLoop (811)", "Cancel keeps the prior trace");
        drop(trace);
        wait(true);
        filter("anettrace.app && anettrace.name == \"RenderLoop\" && anettrace.tid == 811 && anettrace.process_id == 800");
        require(cf->displayed_count == 4, "Registered fields filter the right stream");
        drop(folder.filePath("replacement.trace"));
        wait(true);
        require(!cf->displayed_count, "Refresh a thread filter when replacing a trace");
        filter({});
        require(label(0) == "HttpWorker (811)" && prefs.num_cols == columns + 1,
                "A replacement refreshes the same column");
        drop(trace);
        wait(true);
        require(label(0) == "RenderLoop (811)", "Restore original annotations");
        auto raw = AnetTrace::read(trace);
        const auto key = AnetTrace::tuple(6, QHostAddress("192.0.2.1"), 51234, QHostAddress("198.51.100.2"), 443);
        AnetTrace::Matcher collision(std::move(raw));
        collision.add(1, key, 1700000000000000000LL, 0);
        collision.add(2, key, 1700000000000000000LL, 0);
        collision.add(3, key, 1700000000000000000LL, 1);
        require(!collision.finish().matched, "An ambiguous timestamp must not select a stream");
        filter("anettrace.syscall == 0");
        require(cf->displayed_count == 2, "Packet context is distinguishable in filters");
        filter({});
    } else {
        QSet<unsigned> workers, echoes;
        for (unsigned n = 1; n <= cf->count; ++n) {
            const auto *entry = controller->lookup(cf->epan, n);
            require(entry && entry->syscall && entry->threads.size() == 2, "Both loopback endpoints have I/O evidence");
            const auto &worker = entry->threads.at(0);
            const auto &echo = entry->threads.at(1);
            require(worker.name == "WS-net-worker" && echo.name == "WS-local-echo" &&
                    worker.pid == worker.tid && echo.pid == worker.pid && worker.tid != echo.tid,
                    "Recover actual parent names, process and thread identities");
            workers.insert(worker.tid);
            echoes.insert(echo.tid);
            const auto text = label(static_cast<int>(n - 1));
            require(text.contains("WS-net-worker") && text.contains("WS-local-echo") &&
                    !text.contains("Network") && !text.contains("ksoftirqd") && !text.contains("kworker"),
                    "Display both application names, never the Network track label or a kernel thread");
        }
        require(workers.size() == 1 && echoes.size() == 8, "All eight TCP/UDP and IPv4/IPv6 exchanges");
        fprintf(stderr, "Verified %u packets, one worker and %lld echo threads\n", cf->count,
                static_cast<long long>(echoes.size()));
        filter("anettrace.name == \"WS-local-echo\" && anettrace.syscall");
        require(cf->displayed_count == cf->count, "Every recorded loopback flow is filterable");
        filter({});
    }
    const auto images = qEnvironmentVariable("WS_ANET_IMAGES");
    if (!images.isEmpty() && synthetic) {
        QCoreApplication::processEvents();
        packets->grab().save(QDir(images).filePath("thread-column.png"));
    }
    if (synthetic) filter("anettrace.name == \"RenderLoop\"");
    remove->trigger();
    if (synthetic) {
        require(!cf->displayed_count, "Detaching re-applies a filter that depends on AnetTrace metadata");
        filter({});
    }
    require(column() < 0 && prefs.num_cols == columns && !remove->isEnabled() && !controller->lookup(cf->epan, 1),
            "Detach removes only the auto-added column and all frame associations");
    drop(trace);
    wait(true);
    require(window->openCaptureFile(name), "Reopen capture");
    require(column() < 0 && !controller->lookup(cf->epan, 1), "Reopen cannot retain stale frame mappings");
    fprintf(stderr, "ANETTRACE RESULT: PASS\n");
    QCoreApplication::exit(0);
}
void schedule() { QTimer::singleShot(0, run); }
}

Q_COREAPP_STARTUP_FUNCTION(schedule)
int main(int argc, char **argv) { return wireshark_application_main(argc, argv); }
