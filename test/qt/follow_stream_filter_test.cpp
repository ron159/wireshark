/*
 * Follow Stream integration regression, linked against the real GUI.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// Reuse the production initialization, dissectors, packet list and event loop.
// run_follow_stream_filter_test.py replaces only main.cpp.o at link time.
#define main wireshark_application_main
#include "ui/qt/main.cpp"
#undef main

#include "ui/qt/follow_stream_action.h"
#include "ui/qt/follow_stream_dialog.h"
#include "ui/qt/packet_list.h"

#include <QComboBox>
#include <QContextMenuEvent>
#include <QDialogButtonBox>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QItemSelectionModel>
#include <QMenu>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QScreen>
#include <QSet>
#include <QSpinBox>
#include <QTimer>

namespace {

struct ScanCounts {
    int rescans_started = 0;
    int rescans_finished = 0;
    int retaps_started = 0;
    int retaps_finished = 0;
};

WiresharkMainWindow *window = nullptr;
capture_file *capture = nullptr;
ScanCounts scans;
int failures = 0;
qint64 last_follow_elapsed = 0;
QElapsedTimer startup_timer;

void check(bool condition, const QString &message)
{
    fprintf(stderr, "%s: %s\n", condition ? "PASS" : "FAIL", qPrintable(message));
    if (!condition) {
        failures++;
    }
}

// Filter actions are queued by MainWindow::filterPackets. Drain MetaCall before
// inspecting cfile or resetting counters, including between Close and reopen.
void settleEvents()
{
    for (int i = 0; i < 3; i++) {
        QCoreApplication::sendPostedEvents(nullptr, QEvent::MetaCall);
        QCoreApplication::processEvents(QEventLoop::AllEvents);
    }
}

void checkSingleScan(const QString &operation)
{
    fprintf(stderr, "FOLLOW TIMING: %s: %lld ms (%u capture packets)\n",
            qPrintable(operation), static_cast<long long>(last_follow_elapsed), capture->count);
    check(scans.rescans_started == 1 && scans.rescans_finished == 1 &&
          scans.retaps_started == 0 && scans.retaps_finished == 0,
          QStringLiteral("%1 uses one completed rescan and no independent retap "
                         "(rescan %2/%3, retap %4/%5)")
              .arg(operation).arg(scans.rescans_started).arg(scans.rescans_finished)
              .arg(scans.retaps_started).arg(scans.retaps_finished));
}

void checkPayload(FollowStreamDialog *dialog, const QString &protocol, int stream)
{
    if (!dialog) {
        check(false, QStringLiteral("Follow Stream dialog exists"));
        return;
    }

    auto *charset = dialog->findChild<QComboBox *>(QStringLiteral("cbCharset"));
    auto *delta = dialog->findChild<QComboBox *>(QStringLiteral("deltaComboBox"));
    auto *content = dialog->findChild<QPlainTextEdit *>(QStringLiteral("teStreamContent"));
    check(charset && delta && content, QStringLiteral("real stream display controls exist"));
    if (!charset || !delta || !content) {
        return;
    }
    auto *stream_control = dialog->findChild<QSpinBox *>(QStringLiteral("streamNumberSpinBox"));
    check(charset->isEnabled() && delta->isEnabled() && stream_control && !stream_control->isReadOnly(),
          QStringLiteral("completed stream restores display and stream controls"));
    check(charset->currentIndex() == 0 && delta->currentIndex() == 0,
          QStringLiteral("stream is shown as ASCII without timing metadata"));
    const QString prefix = protocol.toUpper() + QLatin1Char('-') + QString::number(stream);
    // ASCII Follow separates direction changes with an additional newline.
    const QString expected = prefix + QStringLiteral("-CLIENT\n\n") + prefix + QStringLiteral("-SERVER\n");
    check(content->toPlainText() == expected,
          QStringLiteral("%1 stream %2 payload has both directions exactly once").arg(protocol).arg(stream));
    if (content->toPlainText() != expected) {
        fprintf(stderr, "PAYLOAD: actual=%s expected=%s (UTF-8 hex)\n",
                content->toPlainText().toUtf8().toHex().constData(), expected.toUtf8().toHex().constData());
    }
}

void checkStream(FollowStreamDialog *dialog, const QString &protocol, int stream)
{
    const QString filter = protocol + QStringLiteral(".stream eq ") + QString::number(stream);
    check(window->getFilter() == filter && QString::fromUtf8(capture->dfilter) == filter,
          QStringLiteral("display filter entry and capture both equal %1").arg(filter));
    check(capture->displayed_count == (protocol == QStringLiteral("tcp") ? 5U : 2U),
          QStringLiteral("main packet list contains the complete %1 stream %2").arg(protocol).arg(stream));
    checkPayload(dialog, protocol, stream);
}

FollowStreamDialog *openSelected(int proto)
{
    QElapsedTimer timer;
    timer.start();
    check(QMetaObject::invokeMethod(window, "openFollowStreamDialog", Qt::DirectConnection,
                                   Q_ARG(int, proto)),
          QStringLiteral("normal selected-packet Follow action runs"));
    settleEvents();
    last_follow_elapsed = timer.elapsed();
    return window->findChild<FollowStreamDialog *>();
}

FollowStreamDialog *openIndex(int proto, unsigned stream)
{
    QElapsedTimer timer;
    timer.start();
    check(QMetaObject::invokeMethod(window, "openFollowStreamDialog", Qt::DirectConnection,
                                   Q_ARG(int, proto), Q_ARG(unsigned, stream),
                                   Q_ARG(unsigned, 0U), Q_ARG(bool, true)),
          QStringLiteral("normal conversation-index Follow action runs"));
    settleEvents();
    last_follow_elapsed = timer.elapsed();
    return window->findChild<FollowStreamDialog *>();
}

void closeDialog(FollowStreamDialog *dialog)
{
    QPointer<FollowStreamDialog> closed_dialog(dialog);
    auto *buttons = dialog ? dialog->findChild<QDialogButtonBox *>(QStringLiteral("buttonBox")) : nullptr;
    check(buttons && buttons->button(QDialogButtonBox::Close), QStringLiteral("Close button exists"));
    if (buttons && buttons->button(QDialogButtonBox::Close)) {
        buttons->button(QDialogButtonBox::Close)->click();
    }
    settleEvents();
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    check(closed_dialog.isNull(), QStringLiteral("closed dialog is released after pending events"));
}

FollowStreamDialog *openPending(int proto, unsigned stream)
{
    check(QMetaObject::invokeMethod(window, "openFollowStreamDialog", Qt::DirectConnection,
                                   Q_ARG(int, proto), Q_ARG(unsigned, stream),
                                   Q_ARG(unsigned, 0U), Q_ARG(bool, true)),
          QStringLiteral("Follow action queues its display-filter update"));
    return window->findChild<FollowStreamDialog *>();
}

struct CancelAtPacket {
    bool fired = false;
};

tap_packet_status cancelAtPacket(void *data, packet_info *info, epan_dissect_t *, const void *, tap_flags_t)
{
    auto *cancel = static_cast<CancelAtPacket *>(data);
    if (!cancel->fired && info->num >= 6) {
        cancel->fired = true;
        window->captureFile()->stopLoading();
    }
    return TAP_PACKET_DONT_REDRAW;
}

tap_packet_status pumpQueuedFilter(void *data, packet_info *, epan_dissect_t *, const void *, tap_flags_t)
{
    auto *fired = static_cast<bool *>(data);
    if (!*fired) {
        *fired = true;
        QCoreApplication::sendPostedEvents(window, QEvent::MetaCall);
    }
    return TAP_PACKET_DONT_REDRAW;
}

void runLifecycleChecks(int proto, const QString &protocol)
{
    // Click Close before delivering the filter action's queued MetaCall.
    FollowStreamDialog *dialog = openPending(proto, 1U);
    closeDialog(dialog);
    check(QString::fromUtf8(capture->dfilter) == protocol + QStringLiteral(".stream eq 1"),
          QStringLiteral("pending filter completes safely after immediate Close"));

    // Close from inside a real scan, where deleting the dialog immediately would
    // invalidate the capture-event callback currently on the stack.
    dialog = openPending(proto, 0U);
    QPointer<FollowStreamDialog> closing_dialog(dialog);
    bool closed_during_scan = false;
    auto close_connection = QObject::connect(window->captureFile(), &CaptureFile::captureEvent,
                                             window, [&](CaptureEvent event) {
        if (!closed_during_scan && event.captureContext() == CaptureEvent::Rescan &&
            event.eventType() == CaptureEvent::Started && closing_dialog) {
            closed_during_scan = true;
            auto *buttons = closing_dialog->findChild<QDialogButtonBox *>(QStringLiteral("buttonBox"));
            buttons->button(QDialogButtonBox::Close)->click();
        }
    });
    settleEvents();
    QObject::disconnect(close_connection);
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    check(closed_during_scan && closing_dialog.isNull() && !capture->read_lock,
          QStringLiteral("closing during rescan releases the dialog after scan completion"));

    // Apply a different filter while read_lock is held. The core aborts and
    // restarts the rescan, and the Follow listener must survive that first pass.
    scans = {};
    dialog = openPending(proto, 0U);
    bool restarted = false;
    const QString replacement_filter = protocol + QStringLiteral(".stream eq 1");
    auto restart_connection = QObject::connect(window->captureFile(), &CaptureFile::captureEvent,
                                               window, [&](CaptureEvent event) {
        if (!restarted && event.captureContext() == CaptureEvent::Rescan &&
            event.eventType() == CaptureEvent::Started) {
            restarted = true;
            window->filterPackets(replacement_filter);
            QCoreApplication::sendPostedEvents(window, QEvent::MetaCall);
        }
    });
    settleEvents();
    QObject::disconnect(restart_connection);
    check(restarted && scans.rescans_started == 2 && scans.rescans_finished == 2 &&
          QString::fromUtf8(capture->dfilter) == replacement_filter && !capture->read_lock,
          QStringLiteral("a real filter change restarts and completes the scan"));
    fprintf(stderr, "RESTART: injected=%d rescans=%d/%d filter=%s\n", restarted,
            scans.rescans_started, scans.rescans_finished, capture->dfilter);
    checkPayload(dialog, protocol, 0);
    closeDialog(dialog);

    // The new dialog misses the Started notification currently being emitted.
    // It must only balance lifecycle notifications that it actually received.
    bool opened_during_scan = false;
    FollowStreamDialog *new_dialog = nullptr;
    auto create_connection = QObject::connect(window->captureFile(), &CaptureFile::captureEvent,
                                              window, [&](CaptureEvent event) {
        if (!opened_during_scan && event.captureContext() == CaptureEvent::Rescan &&
            event.eventType() == CaptureEvent::Started) {
            opened_during_scan = true;
            new_dialog = openPending(proto, 1U);
            QCoreApplication::sendPostedEvents(window, QEvent::MetaCall);
        }
    });
    window->filterPackets(protocol + QStringLiteral(".stream eq 0"));
    settleEvents();
    QObject::disconnect(create_connection);
    check(opened_during_scan && new_dialog, QStringLiteral("Follow can be opened during an existing rescan"));
    checkStream(new_dialog, protocol, 1);

    // This dialog already receives the old scan's Started. A Follow request
    // made during that scan belongs to a newer generation and must wait for
    // its own scan, even if the old scan finishes with no queued restart yet.
    bool requested_during_scan = false;
    bool old_scan_finished = false;
    QString held_filter;
    bool held_force = false;
    int held_requests = 0;
    check(QObject::disconnect(new_dialog, &FollowStreamDialog::updateFilter,
                              window, &WiresharkMainWindow::filterPackets),
          QStringLiteral("temporarily hold the public Follow filter request"));
    auto hold_connection = QObject::connect(new_dialog, &FollowStreamDialog::updateFilter,
                                            window, [&](QString filter, bool force) {
        held_filter = filter;
        held_force = force;
        held_requests++;
    });
    const QString ordinary_filter = protocol + QStringLiteral(" && frame.number >= 1");
    auto generation_connection = QObject::connect(window->captureFile(), &CaptureFile::captureEvent,
                                                  window, [&](CaptureEvent event) {
        if (event.captureContext() != CaptureEvent::Rescan) {
            return;
        }
        if (!requested_during_scan && event.eventType() == CaptureEvent::Started) {
            requested_during_scan = true;
            auto *spin = new_dialog->findChild<QSpinBox *>(QStringLiteral("streamNumberSpinBox"));
            spin->setValue(0);
            // The public signal observer holds this request until the old
            // scan returns, even if its progress UI processes other events.
        } else if (requested_during_scan && !old_scan_finished &&
                   event.eventType() == CaptureEvent::Finished) {
            old_scan_finished = true;
            check(QString::fromUtf8(capture->dfilter) == ordinary_filter,
                  QStringLiteral("old scan finishes before the newer Follow filter is delivered"));
            // Deliver a prematurely scheduled render, but not the main window's
            // queued filter action. Correct code has no completed render yet.
            QCoreApplication::sendPostedEvents(new_dialog, QEvent::MetaCall);
            auto *charset = new_dialog->findChild<QComboBox *>(QStringLiteral("cbCharset"));
            check(charset && !charset->isEnabled(),
                  QStringLiteral("old scan cannot complete a newer Follow request"));
        }
    });
    window->filterPackets(ordinary_filter);
    settleEvents();
    QObject::disconnect(generation_connection);
    QObject::disconnect(hold_connection);
    QObject::connect(new_dialog, &FollowStreamDialog::updateFilter,
                     window, &WiresharkMainWindow::filterPackets);
    check(requested_during_scan && old_scan_finished,
          QStringLiteral("existing Follow requests a new stream during another scan"));
    check(held_requests == 1 && held_filter == protocol + QStringLiteral(".stream eq 0") && held_force,
          QStringLiteral("one complete Follow request was held at the public signal boundary"));
    window->filterPackets(held_filter, held_force);
    settleEvents();
    checkStream(new_dialog, protocol, 0);
    closeDialog(new_dialog);

    // A real frame tap requests cancellation after the sixth packet, avoiding
    // sleeps and progress-dialog timing. Retry the same filter afterwards.
    dialog = openPending(proto, 1U);
    CancelAtPacket cancel;
    GString *error = register_tap_listener("frame", &cancel, nullptr, 0, nullptr,
                                           cancelAtPacket, nullptr, nullptr);
    check(error == nullptr, QStringLiteral("cancellation observer attaches to real frame tap"));
    if (error) {
        g_string_free(error, TRUE);
    }
    settleEvents();
    if (!error) {
        remove_tap_listener(&cancel);
        auto *stream = dialog->findChild<QSpinBox *>(QStringLiteral("streamNumberSpinBox"));
        check(cancel.fired && capture->stop_flag && !capture->read_lock && stream && !stream->isReadOnly(),
              QStringLiteral("cancelled filtering finishes and restores stream controls"));
    }
    closeDialog(dialog);
    scans = {};
    dialog = openIndex(proto, 1U);
    checkStream(dialog, protocol, 1);
    checkSingleScan(QStringLiteral("retrying the same stream after cancellation"));
    closeDialog(dialog);

    // An unrelated retap may occur while the follow filter is still queued.
    // It must neither consume the listener nor strand a queued filter forever.
    dialog = openPending(proto, 0U);
    bool pumped_filter = false;
    error = register_tap_listener("frame", &pumped_filter, nullptr, 0, nullptr,
                                  pumpQueuedFilter, nullptr, nullptr);
    check(error == nullptr, QStringLiteral("pending filter observer attaches to real frame tap"));
    if (error) {
        g_string_free(error, TRUE);
    }
    cf_retap_packets(capture);
    if (!error) {
        remove_tap_listener(&pumped_filter);
        check(pumped_filter, QStringLiteral("queued filter is delivered while retap holds the read lock"));
    }
    settleEvents();
    checkStream(dialog, protocol, 0);
    check(capture->redissection_queued == RESCAN_NONE && !capture->read_lock,
          QStringLiteral("retap while Follow is pending leaves no stranded rescan"));
    closeDialog(dialog);
}

QList<FollowStreamDialog *> visibleStreams()
{
    QList<FollowStreamDialog *> dialogs;
    for (QWidget *widget : QApplication::topLevelWidgets()) {
        auto *dialog = qobject_cast<FollowStreamDialog *>(widget);
        if (dialog && dialog->isVisible()) dialogs << dialog;
    }
    return dialogs;
}

void runHttpChecks()
{
    auto *list = window->findChild<PacketList *>();
    auto *menu = window->findChild<QMenu *>("menuFollow");
    const QString filter = QStringLiteral("http.request.method == \"GET\"");
    check(list && menu && capture->displayed_count == 4 && window->getFilter() == filter,
          QStringLiteral("three connections supply four visible GET requests"));
    if (!list || !menu) return;

    auto select = [list](std::initializer_list<int> rows) {
        QItemSelection selection;
        for (int row : rows) {
            const auto index = list->model()->index(row, 0);
            selection.select(index, index);
        }
        list->selectionModel()->select(selection, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
        settleEvents();
    };
    auto action = [menu](const char *protocol) -> FollowStreamAction * {
        for (auto *item : menu->findChildren<FollowStreamAction *>()) {
            if (qstrcmp(item->filterName(), protocol) == 0) return item;
        }
        return nullptr;
    };
    auto checkList = [&]() {
        check(window->getFilter() == filter && QString::fromUtf8(capture->dfilter) == filter &&
              capture->displayed_count == 4 && list->model()->rowCount() == 4,
              QStringLiteral("the GET filter and its results stay in place"));
    };
    auto checkMenu = [list, menu](int row, QAction *item) {
        const QPoint pos = list->visualRect(list->model()->index(row, 0)).center();
        QContextMenuEvent event(QContextMenuEvent::Mouse, pos, list->viewport()->mapToGlobal(pos));
        QApplication::sendEvent(list->viewport(), &event);
        auto *context = qobject_cast<QMenu *>(QApplication::activePopupWidget());
        bool offered = false;
        if (context) {
            for (auto *submenu : context->findChildren<QMenu *>()) {
                if (submenu->title() == menu->title() && submenu->actions().contains(item)) offered = true;
            }
            context->close();
        }
        check(offered && item->isEnabled() && item->isVisible(),
              QStringLiteral("packet list context menu offers %1").arg(item->text()));
    };
    auto checkContent = [](FollowStreamDialog *dialog, int stream) {
        const QString text = dialog->findChild<QPlainTextEdit *>("teStreamContent")->toPlainText();
        const int count = stream == 0 ? 2 : 1;
        check(text.count(QStringLiteral("GET /stream-%1/").arg(stream)) == count &&
              text.count(QStringLiteral("reply-%1-").arg(stream)) == count &&
              text.count(QStringLiteral("GET /")) == count && text.count(QStringLiteral("reply-")) == count,
              QStringLiteral("stream %1 has only its own requests and unfiltered responses, once").arg(stream));
    };

    // Use the same Ctrl-click (Command-click on macOS) route as a user.
    auto click = [list](int row, Qt::KeyboardModifiers modifiers) {
        const QPoint pos = list->visualRect(list->model()->index(row, 0)).center();
        const QPoint global = list->viewport()->mapToGlobal(pos);
        QMouseEvent press(QEvent::MouseButtonPress, pos, global, Qt::LeftButton, Qt::LeftButton, modifiers);
        QMouseEvent release(QEvent::MouseButtonRelease, pos, global, Qt::LeftButton, Qt::NoButton, modifiers);
        QApplication::sendEvent(list->viewport(), &press);
        QApplication::sendEvent(list->viewport(), &release);
        settleEvents();
    };
    click(0, Qt::NoModifier);
    click(2, Qt::ControlModifier);
    const auto frames = window->selectedFrames();
    auto *http = action("http");
    auto *tcp = action("tcp");
    auto *udp = action("udp");
    check(frames.size() == 2 && http && http->isEnabled() && tcp && tcp->isEnabled() &&
          udp && !udp->isEnabled(), QStringLiteral("two selected GETs offer HTTP and TCP Follow, but no UDP"));
    if (!http || !http->isEnabled()) return;
    checkMenu(2, http);
    scans = {};
    http->trigger();
    settleEvents();
    const auto dialogs = visibleStreams();
    check(dialogs.size() == 2 && scans.retaps_started == 1 && scans.retaps_finished == 1 &&
          scans.rescans_started == 0 && window->selectedFrames() == frames,
          QStringLiteral("one shared retap opens two windows without replacing the selected rows"));
    checkList();
    if (dialogs.size() != 2) return;
    auto *first = dialogs.first();
    auto *second = dialogs.last();
    if (first->findChild<QSpinBox *>("streamNumberSpinBox")->value() != 0) std::swap(first, second);
    checkContent(first, 0);
    checkContent(second, 1);
    const QRect screen = first->screen()->availableGeometry();
    for (auto *dialog : dialogs) {
        const QRect rect = dialog->frameGeometry();
        fprintf(stderr, "GEOMETRY: %dx%d+%d+%d, minimum %dx%d, available %dx%d+%d+%d\n",
                rect.width(), rect.height(), rect.x(), rect.y(), dialog->minimumSizeHint().width(),
                dialog->minimumSizeHint().height(), screen.width(), screen.height(), screen.x(), screen.y());
        auto *buttons = dialog->findChild<QDialogButtonBox *>("buttonBox");
        bool has_back = false;
        for (auto *button : buttons->buttons()) {
            has_back |= button->isVisible() && button->text() == QCoreApplication::translate("FollowStreamDialog", "Back");
        }
        check(!has_back, QStringLiteral("independent stream has no filter-restoring Back button"));
    }
    check(!first->geometry().intersects(second->geometry()) && screen.contains(first->geometry()) &&
          screen.contains(second->geometry()), QStringLiteral("both streams fit on screen without covering each other"));
    scans = {};
    first->findChild<QSpinBox *>("streamNumberSpinBox")->setValue(2);
    settleEvents();
    check(scans.retaps_finished == 1 && scans.rescans_started == 0,
          QStringLiteral("switching one independent stream does not refilter"));
    checkContent(first, 2);
    checkContent(second, 1);
    checkList();
    closeDialog(first);
    checkContent(second, 1);
    closeDialog(second);
    checkList();

    select({0, 1});
    scans = {};
    tcp->trigger();
    settleEvents();
    const auto same = visibleStreams();
    check(same.size() == 1 && scans.retaps_finished == 1 && scans.rescans_started == 0,
          QStringLiteral("two GETs on one persistent connection open one TCP stream"));
    if (same.size() == 1) {
        checkContent(same.first(), 0);
        closeDialog(same.first());
    }
    checkList();

    // The menu action is queued. A later selection must not turn a batch into
    // an ordinary single-packet Follow that overwrites the user's filter.
    select({0, 2});
    http->trigger();
    select({3});
    const auto queued = visibleStreams();
    check(queued.size() == 2 && window->getFilter() == filter,
          QStringLiteral("queued Follow uses the streams selected when triggered"));
    for (auto *dialog : queued) closeDialog(dialog);
    if (window->getFilter() != filter) {
        window->filterPackets(filter);
        settleEvents();
    }

    select({0, 2});
    CancelAtPacket cancel;
    GString *error = register_tap_listener("frame", &cancel, nullptr, 0, nullptr, cancelAtPacket, nullptr, nullptr);
    check(!error, QStringLiteral("cancellation observer attaches for the shared retap"));
    if (!error) {
        tcp->trigger();
        settleEvents();
        remove_tap_listener(&cancel);
        check(cancel.fired && !capture->read_lock && visibleStreams().isEmpty(),
              QStringLiteral("cancelling a shared retap never leaves partial streams open"));
        for (auto *dialog : visibleStreams()) closeDialog(dialog);
        checkList();
    } else {
        g_string_free(error, true);
    }

    auto close_connection = QObject::connect(window->captureFile(), &CaptureFile::captureEvent,
                                             window, [](CaptureEvent event) {
        if (event.captureContext() == CaptureEvent::Retap && event.eventType() == CaptureEvent::Started) {
            const auto open = visibleStreams();
            if (open.size() == 2) open.first()->QDialog::close();
        }
    });
    http->trigger();
    settleEvents();
    QObject::disconnect(close_connection);
    const auto surviving = visibleStreams();
    check(surviving.size() == 1 && !capture->read_lock,
          QStringLiteral("closing one stream during the shared pass leaves the other open"));
    for (auto *dialog : surviving) {
        checkContent(dialog, dialog->findChild<QSpinBox *>("streamNumberSpinBox")->value());
        closeDialog(dialog);
    }
    checkList();

    select({0});
    auto *keep = window->findChild<QAction *>("actionFollowKeepFilter");
    check(keep && keep->isCheckable() && !keep->isChecked(),
          QStringLiteral("single selection can opt in to keeping the display filter"));
    if (!keep) return;
    checkMenu(0, keep);
    keep->trigger();
    http->trigger();
    settleEvents();
    select({3});
    http->trigger();
    settleEvents();
    auto sequential = visibleStreams();
    check(sequential.size() == 2, QStringLiteral("individual GETs can also be followed sequentially"));
    if (sequential.size() == 2) {
        for (auto *dialog : sequential) {
            checkContent(dialog, dialog->findChild<QSpinBox *>("streamNumberSpinBox")->value());
        }
        if (sequential.first()->findChild<QSpinBox *>("streamNumberSpinBox")->value() != 0) {
            std::swap(sequential.first(), sequential.last());
        }
        closeDialog(sequential.first());
        select({2});
        http->trigger();
        settleEvents();
        sequential = visibleStreams();
        check(sequential.size() == 2 && !sequential.first()->geometry().intersects(sequential.last()->geometry()),
              QStringLiteral("a replacement stream uses the free half of the screen"));
    }
    checkList();
    window->filterPackets(QStringLiteral("frame.number == 1"));
    settleEvents();
    for (auto *dialog : sequential) closeDialog(dialog);
    check(window->getFilter() == QStringLiteral("frame.number == 1"),
          QStringLiteral("closing independent windows leaves a later filter untouched"));
    window->filterPackets(QString());
    settleEvents();
    select({0, 3});
    check(tcp->isEnabled() && !http->isEnabled(), QStringLiteral("a SYN and GET only share TCP"));
    select({0, 1, 2, 3, 4, 5, 6, 7, 8});
    check(!tcp->isEnabled() && !http->isEnabled() && !keep->isVisible(),
          QStringLiteral("large selections cannot open a flood of windows"));

    const QString h2_filter = QStringLiteral("http2.type == 1 && tcp.dstport == 50001");
    window->filterPackets(h2_filter);
    settleEvents();
    select({0, 1});
    auto *http2 = action("http2");
    check(http2 && http2->isEnabled() && tcp->selectedStreams().size() == 1,
          QStringLiteral("HTTP/2 requests share one TCP stream"));
    if (!http2 || !http2->isEnabled()) return;
    scans = {};
    http2->trigger();
    settleEvents();
    const auto multiplexed = visibleStreams();
    QSet<int> substreams;
    for (auto *dialog : multiplexed) {
        const int id = dialog->findChild<QSpinBox *>("subStreamNumberSpinBox")->value();
        substreams.insert(id);
        const QString text = dialog->findChild<QPlainTextEdit *>("teStreamContent")->toPlainText();
        check(text.count("H2-REPLY-") == 1 && text.contains(QStringLiteral("H2-REPLY-%1").arg(id)),
              QStringLiteral("the HTTP/2 response belongs to substream %1").arg(id));
        closeDialog(dialog);
    }
    check(multiplexed.size() == 2 && substreams == QSet<int>{1, 3} && scans.retaps_finished == 1 &&
          scans.rescans_started == 0 && window->getFilter() == h2_filter,
          QStringLiteral("multiplexed HTTP/2 substreams are followed separately in one pass"));
}

void runChecks()
{
    recent.gui_follow_show = SHOW_ASCII;
    recent.gui_follow_delta = FOLLOW_DELTA_NONE;
    const QString protocol = qEnvironmentVariable("WS_FOLLOW_TEST_PROTOCOL", "tcp");
    const int proto = proto_get_id_by_filter_name(protocol.toUtf8().constData());
    const QString previous_filter = window->getFilter();
    const uint32_t previous_count = capture->displayed_count;

    const unsigned background_packets = qEnvironmentVariableIntValue("WS_FOLLOW_TEST_BACKGROUND_PACKETS");
    QObject::connect(window->captureFile(), &CaptureFile::captureEvent, window, [](CaptureEvent event) {
        if (event.captureContext() == CaptureEvent::Rescan) {
            if (event.eventType() == CaptureEvent::Started) scans.rescans_started++;
            if (event.eventType() == CaptureEvent::Finished) scans.rescans_finished++;
        } else if (event.captureContext() == CaptureEvent::Retap) {
            if (event.eventType() == CaptureEvent::Started) scans.retaps_started++;
            if (event.eventType() == CaptureEvent::Finished) scans.retaps_finished++;
        }
    });

    if (protocol == QStringLiteral("http")) {
        runHttpChecks();
        fprintf(stderr, "FOLLOW STREAM RESULT (http): %d failure(s)\n", failures);
        QCoreApplication::exit(failures ? 1 : 0);
        return;
    }
    check(proto >= 0 && capture->count == 14 + background_packets && capture->edt,
          QStringLiteral("deterministic TCP/UDP fixture loaded and packet selected"));
    scans = {};
    FollowStreamDialog *dialog = openSelected(proto);
    checkStream(dialog, protocol, 0);
    checkSingleScan(QStringLiteral("selected-packet Follow"));

    auto *stream = dialog ? dialog->findChild<QSpinBox *>(QStringLiteral("streamNumberSpinBox")) : nullptr;
    check(stream && stream->maximum() >= 1, QStringLiteral("both fixture streams are available"));
    if (stream) {
        scans = {};
        QElapsedTimer timer;
        timer.start();
        stream->setValue(1);
        settleEvents();
        last_follow_elapsed = timer.elapsed();
        checkStream(dialog, protocol, 1);
        checkSingleScan(QStringLiteral("switching streams"));
    }

    scans = {};
    closeDialog(dialog);
    const QString current_filter = protocol + QStringLiteral(".stream eq 1");
    check(window->getFilter() == current_filter && QString::fromUtf8(capture->dfilter) == current_filter,
          QStringLiteral("Close preserves the current stream filter"));
    check(scans.rescans_started == 0 && scans.retaps_started == 0,
          QStringLiteral("Close does not scan the capture"));

    // A forced filter must still collect data when the text is unchanged.
    scans = {};
    dialog = openIndex(proto, 1U);
    checkStream(dialog, protocol, 1);
    checkSingleScan(QStringLiteral("reopening the same filtered stream"));

    // Another independent retap while the dialog remains open must not append
    // to its completed stream: the listener must have been removed.
    window->captureFile()->retapPackets();
    settleEvents();
    checkStream(dialog, protocol, 1);
    closeDialog(dialog);

    window->filterPackets(previous_filter);
    settleEvents();
    scans = {};
    dialog = openIndex(proto, 1U);
    checkStream(dialog, protocol, 1);
    checkSingleScan(QStringLiteral("following an explicit conversation index"));
    check(dialog && QMetaObject::invokeMethod(dialog, "backButton", Qt::DirectConnection),
          QStringLiteral("Back action runs"));
    settleEvents();
    check(window->getFilter() == previous_filter &&
          QString::fromUtf8(capture->dfilter) == previous_filter &&
          capture->displayed_count == previous_count,
          QStringLiteral("Back restores the original filter and packet list"));
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);

    window->filterPackets(QString());
    settleEvents();
    check(window->getFilter().isEmpty() && QString::fromUtf8(capture->dfilter).isEmpty() &&
          capture->displayed_count == capture->count,
          QStringLiteral("clearing the initial filter displays every packet"));
    scans = {};
    dialog = openIndex(proto, 1U);
    checkStream(dialog, protocol, 1);
    checkSingleScan(QStringLiteral("following with an empty initial filter"));
    check(dialog && QMetaObject::invokeMethod(dialog, "backButton", Qt::DirectConnection),
          QStringLiteral("Back action runs with an empty previous filter"));
    settleEvents();
    check(window->getFilter().isEmpty() && QString::fromUtf8(capture->dfilter).isEmpty() &&
          capture->displayed_count == capture->count,
          QStringLiteral("Back restores the empty filter and all packets"));
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    window->filterPackets(previous_filter);
    settleEvents();

    runLifecycleChecks(proto, protocol);

    fprintf(stderr, "FOLLOW STREAM RESULT (%s): %d failure(s)\n", qPrintable(protocol), failures);
    QCoreApplication::exit(failures ? 1 : 0);
}

void waitForCapture()
{
    for (QWidget *widget : QApplication::topLevelWidgets()) {
        window = qobject_cast<WiresharkMainWindow *>(widget);
        if (window) break;
    }
    capture = window ? window->captureFile()->capFile() : nullptr;
    if (capture && capture->count && capture->edt && !capture->read_lock) {
        settleEvents();
        runChecks();
    } else if (startup_timer.elapsed() > 30000) {
        check(false, QStringLiteral("capture ready within 30 seconds"));
        QCoreApplication::exit(1);
    } else {
        QTimer::singleShot(50, waitForCapture);
    }
}

void scheduleChecks()
{
    startup_timer.start();
    QTimer::singleShot(0, waitForCapture);
}

} // namespace

Q_COREAPP_STARTUP_FUNCTION(scheduleChecks)

int main(int argc, char **argv)
{
    return wireshark_application_main(argc, argv);
}
