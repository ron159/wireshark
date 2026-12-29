/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include "anettrace_controller.h"
#include "packet_list.h"
#include "utils/packet_batch_reader.h"
#include "wireshark_application.h"
#include "wireshark_main_window.h"
#include <epan/column.h>
#include <epan/dfilter/dfilter.h>
#include <epan/packet.h>
#include <ui/preference_utils.h>
#include <QAction>
#include <QElapsedTimer>
#include <QFileDialog>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QHostAddress>
#include <QMenu>
#include <QPointer>
#include <QtConcurrent>
#include <QtEndian>
#include <algorithm>

namespace {
constexpr const char *ThreadField = "anettrace.thread";
int protocol = -1, threadField = -1, nameField = -1, tidField = -1, pidField = -1;
int syscallField = -1, subtree = -1;
QPointer<AnetTraceController> active;
bool registered = false;

// This postdissector has no packet parser or per-pass state. It only exposes
// immutable, capture-local annotations, including during redissection.
int displayThreads(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *)
{
    if (!tree || !active) return 0;
    const auto *entry = active->lookup(pinfo->epan, pinfo->num);
    if (!entry) return 0;
    auto *item = proto_tree_add_protocol_format(tree, protocol, tvb, 0, 0,
            "AnetTrace: %s%s", entry->syscall ? "Application I/O" : "Observed packet context only",
            entry->truncated ? " (first 32 threads)" : "");
    proto_item_set_generated(item);
    auto *details = proto_item_add_subtree(item, subtree);
    proto_item_set_generated(proto_tree_add_boolean(details, syscallField, tvb, 0, 0, entry->syscall));
    for (const auto &owner : entry->threads) {
        QString label = owner.name.isEmpty() ? QStringLiteral("TID %1").arg(owner.tid)
                                            : QStringLiteral("%1 (%2)").arg(owner.name).arg(owner.tid);
        if (!entry->syscall) label.prepend(QStringLiteral("? "));
        proto_item_set_generated(proto_tree_add_string(details, threadField, tvb, 0, 0, qUtf8Printable(label)));
        if (!owner.name.isEmpty())
            proto_item_set_generated(proto_tree_add_string(details, nameField, tvb, 0, 0, qUtf8Printable(owner.name)));
        proto_item_set_generated(proto_tree_add_uint(details, tidField, tvb, 0, 0, owner.tid));
        proto_item_set_generated(proto_tree_add_uint(details, pidField, tvb, 0, 0, owner.pid));
    }
    return tvb_captured_length(tvb);
}

QHostAddress host(const address &addr)
{
    if (addr.type == AT_IPv4 && addr.len == 4) return QHostAddress(qFromBigEndian<quint32>(addr.data));
    if (addr.type == AT_IPv6 && addr.len == 16) return QHostAddress(static_cast<const quint8 *>(addr.data));
    return {};
}

int threadColumn()
{
    for (unsigned i = 0; i < prefs.num_cols; ++i)
        if (get_column_format(i) == COL_CUSTOM && !get_column_custom_dynamic(i) &&
                g_strcmp0(get_column_custom_fields(i), ThreadField) == 0) return static_cast<int>(i);
    return -1;
}
}

void AnetTraceController::registerFields()
{
    // The AnetTrace pcapng Lua plugin already registers "anettrace" and
    // "anettrace.pid" for packet metadata. Keep trace attribution independent.
    static hf_register_info fields[] = {
        {&threadField, {"Application thread", ThreadField, FT_STRING, BASE_NONE, nullptr, 0,
                        "Thread name and TID. A question mark indicates packet context only.", HFILL}},
        {&nameField, {"Thread name", "anettrace.name", FT_STRING, BASE_NONE, nullptr, 0, nullptr, HFILL}},
        {&tidField, {"Thread ID", "anettrace.tid", FT_UINT32, BASE_DEC, nullptr, 0, nullptr, HFILL}},
        {&pidField, {"Process ID", "anettrace.process_id", FT_UINT32, BASE_DEC, nullptr, 0, nullptr, HFILL}},
        {&syscallField, {"Linked to application I/O", "anettrace.syscall", FT_BOOLEAN, BASE_NONE, nullptr, 0, nullptr, HFILL}}
    };
    static int *trees[] = {&subtree};
    protocol = proto_register_protocol("AnetTrace application threads", "AnetTrace App", "anettrace.app");
    proto_set_cant_toggle(protocol);
    proto_register_field_array(protocol, fields, array_length(fields));
    proto_register_subtree_array(trees, array_length(trees));
}

AnetTraceController::AnetTraceController(WiresharkMainWindow *window, PacketList *packets) :
    QObject(window), capture_(*window->captureFile()), packets_(packets)
{
    setObjectName("anetTraceController");
    auto *menu = window->findChild<QMenu *>("menuAnalyze");
    auto *anchor = window->findChild<QAction *>("actionAnalyzeEnabledProtocols");
    open_ = new QAction(tr("Attach AnetTrace…"), this);
    remove_ = new QAction(this);
    open_->setObjectName("actionAttachAnetTrace");
    remove_->setObjectName("actionRemoveAnetTrace");
    menu->insertAction(anchor, open_);
    menu->insertAction(anchor, remove_);
    menu->insertSeparator(anchor);
    connect(open_, &QAction::triggered, this, [this, window] {
        const auto path = QFileDialog::getOpenFileName(window, tr("Attach AnetTrace"), {},
                tr("Perfetto traces (*.pftrace *.perfetto-trace *.trace *.perfetto *.trace.pb);;All files (*)"));
        if (!path.isEmpty()) attach(path);
    });
    connect(remove_, &QAction::triggered, this, [this] {
        if (cancel_) {
            cancel();
            mainApp->pushStatus(MainApplication::TemporaryStatus, tr("AnetTrace import canceled."));
        } else if (auto *cf = capture_.capFile(); cf && !cf->read_lock) {
            detach(false);
        }
    });
    connect(&capture_, &CaptureFile::captureEvent, this, [this](CaptureEvent event) {
        if ((event.captureContext() == CaptureEvent::File && event.eventType() == CaptureEvent::Closing) ||
                (event.captureContext() == CaptureEvent::Reload && event.eventType() == CaptureEvent::Started)) {
            detach(true);
        }
        updateActions();
    });
    timer_.setSingleShot(true);
    connect(&timer_, &QTimer::timeout, this, &AnetTraceController::scan);
    updateActions();
}

AnetTraceController::~AnetTraceController()
{
    if (cancel_) cancel_->store(true);
}

const AnetTrace::Attribution *AnetTraceController::lookup(const epan_t *session, quint32 frame) const
{
    auto *cf = capture_.capFile();
    return cf && cf->epan == session ? matches_.lookup(frame) : nullptr;
}

bool AnetTraceController::handleDrop(const QString &path)
{
    const auto suffix = QFileInfo(path).suffix().toLower();
    if (suffix != "pftrace" && suffix != "perfetto-trace" && suffix != "perfetto" &&
            !path.endsWith(".trace.pb", Qt::CaseInsensitive)) {
        if (suffix != "trace" && suffix != "pb") return false;
        // .trace may also be an ordinary packet dump. Preserve normal opening.
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly)) return false;
        const auto prefix = file.peek(4);
        if (!prefix.startsWith('\x0a') || prefix == QByteArray::fromHex("0a0d0d0a")) return false;
    }
    attach(path);
    return true;
}

void AnetTraceController::updateActions()
{
    const auto *cf = capture_.capFile();
    open_->setEnabled(cf && cf->state == FILE_READ_DONE && cf->count && !cancel_);
    remove_->setEnabled(cancel_ || matches_.matched);
    remove_->setText(cancel_ ? tr("Cancel AnetTrace Import") : tr("Detach AnetTrace"));
}

void AnetTraceController::cancel()
{
    if (cancel_) cancel_->store(true);
    cancel_.reset();
    timer_.stop();
    matcher_.reset();
    updateActions();
}

void AnetTraceController::failed(const QString &error)
{
    cancel();
    mainApp->pushStatus(MainApplication::TemporaryStatus, error);
    emit importFinished(false, error);
}

void AnetTraceController::attach(const QString &path)
{
    const auto *cf = capture_.capFile();
    if (!cf || cf->state != FILE_READ_DONE || !cf->count || cf->read_lock) {
        failed(tr("Open a packet capture and wait for it to finish loading before attaching AnetTrace."));
        return;
    }
    cancel();
    cancel_ = std::make_shared<std::atomic_bool>(false);
    filename_ = QFileInfo(path).fileName();
    updateActions();
    mainApp->pushStatus(MainApplication::TemporaryStatus, tr("Reading AnetTrace %1…").arg(filename_));
    auto *watcher = new QFutureWatcher<AnetTrace::Trace>(this);
    connect(watcher, &QFutureWatcherBase::finished, this, [this, watcher, cancel = cancel_] {
        watcher->deleteLater();
        if (cancel->load()) return;
        auto trace = watcher->future().takeResult();
        if (!trace.error.isEmpty()) { failed(trace.error); return; }
        skipped_ = trace.skipped;
        matcher_ = std::make_shared<AnetTrace::Matcher>(std::move(trace));
        next_ = 1;
        mainApp->pushStatus(MainApplication::TemporaryStatus, tr("Matching network events to captured streams…"));
        timer_.start(0);
    });
    watcher->setFuture(QtConcurrent::run([path, cancel = cancel_] { return AnetTrace::read(path, cancel); }));
}

void AnetTraceController::scan()
{
    auto *cf = capture_.capFile();
    if (!cf || cf->state != FILE_READ_DONE || !matcher_) { cancel(); return; }
    if (cf->read_lock) { timer_.start(100); return; }
    QString error;
    {
        const int tcp = proto_registrar_get_id_byname("tcp.stream");
        const int udp = proto_registrar_get_id_byname("udp.stream");
        PacketBatchReader reader(cf, {tcp, udp});
        QElapsedTimer budget;
        budget.start();
        while (next_ <= cf->count && budget.elapsed() < 15) {
            auto *frame = frame_data_sequence_find(cf->provider.frames, next_++);
            if (!frame || !frame->has_ts || frame->ignored) continue;
            if (!reader.read(frame)) { error = tr("Could not read packet %1.").arg(frame->num); break; }
            const auto &pi = reader.info();
            if (pi.ptype != PT_TCP && pi.ptype != PT_UDP) continue;
            const auto *stream = reader.field(pi.ptype == PT_TCP ? tcp : udp);
            if (!stream || pi.srcport > 65535 || pi.destport > 65535) continue;
            const auto key = AnetTrace::tuple(pi.ptype == PT_TCP ? 6 : 17, host(pi.net_src),
                    quint16(pi.srcport), host(pi.net_dst), quint16(pi.destport));
            if (key.isEmpty()) continue;
            nstime_t original;
            nstime_delta(&original, &frame->abs_ts, &frame->shift_offset);
            if (original.secs < 0 || original.secs > 9223372035LL) continue;
            const auto epoch = qint64(original.secs) * 1000000000 + original.nsecs;
            if (!matcher_->add(frame->num, key, epoch, fvalue_get_uinteger(stream->value))) {
                error = tr("Too many matching packets or streams. Choose a smaller capture.");
                break;
            }
        }
    }
    if (!error.isEmpty()) { failed(error); return; }
    if (next_ <= cf->count) { timer_.start(0); return; }
    auto *watcher = new QFutureWatcher<AnetTrace::Matches>(this);
    connect(watcher, &QFutureWatcherBase::finished, this, [this, watcher, cancel = cancel_] {
        watcher->deleteLater();
        if (!cancel->load()) complete(watcher->future().takeResult());
    });
    watcher->setFuture(QtConcurrent::run([matcher = std::move(matcher_), cancel = cancel_] {
        return matcher->finish(cancel);
    }));
}

void AnetTraceController::complete(AnetTrace::Matches matches)
{
    auto *cf = capture_.capFile();
    if (!cf || cf->state != FILE_READ_DONE) { cancel(); return; }
    if (cf->read_lock) {
        QTimer::singleShot(100, this, [this, cancel = cancel_, matches = std::move(matches)]() mutable {
            if (!cancel->load()) complete(std::move(matches));
        });
        return;
    }
    if (!matches.matched) {
        failed(tr("No matching TCP or UDP streams. Check the five-tuples and capture times."));
        return;
    }
    if (!registered) {
        register_postdissector(create_dissector_handle(displayThreads, protocol));
        registered = true;
    }
    matches_ = std::move(matches);
    active = this;
    cancel_.reset();
    QString info = tr("%1 · %2 streams · %3 packets · %4 streams with packet context only (?)")
            .arg(filename_).arg(matches_.matchedStreams).arg(matches_.matched).arg(matches_.observedOnly);
    if (skipped_) info += tr(" · %1 events skipped").arg(skipped_);
    updateActions();
    remove_->setToolTip(info);
    refreshColumn(false, false);
    mainApp->pushStatus(MainApplication::TemporaryStatus, info);
    emit importFinished(true, info);
}

void AnetTraceController::detach(bool closing)
{
    cancel();
    if (active != this) return;
    active.clear();
    matches_ = {};
    remove_->setToolTip({});
    updateActions();
    refreshColumn(true, closing);
    if (!closing) mainApp->pushStatus(MainApplication::TemporaryStatus, tr("AnetTrace detached."));
}

void AnetTraceController::refreshColumn(bool remove, bool closing)
{
    int col = threadColumn();
    const auto frozen = packets_->pinnedColumnBoundary();
    if (remove) {
        if (col >= 0 && addedColumn_ && g_list_nth_data(prefs.col_list, col) == addedColumn_) {
            column_prefs_remove_nth(col);
            packets_->columnsChanged();
        } else if (col >= 0 && wasHidden_) {
            packets_->setColumnHidden(col, true);
        }
        addedColumn_ = nullptr;
        wasHidden_ = false;
    } else if (col < 0) {
        // Keep No. and Time at the front. Even a narrow packet list should
        // expose the added column without scrolling past the Info text.
        const int position = std::max(2, frozen);
        col = column_prefs_add_custom(COL_CUSTOM, tr("App thread").toUtf8().constData(), ThreadField, position);
        addedColumn_ = g_list_nth_data(prefs.col_list, col);
        packets_->columnsChanged();
        const bool multiple = std::any_of(matches_.streams.cbegin(), matches_.streams.cend(),
                [](const AnetTrace::Attribution &a) { return a.threads.size() > 1; });
        const int characters = multiple ? 48 : 26;
        packets_->setColumnWidth(col, packets_->fontMetrics().horizontalAdvance(QLatin1Char('M')) * characters);
    } else if (packets_->isColumnHidden(col)) {
        wasHidden_ = true;
        packets_->setColumnHidden(col, false);
    }
    if (frozen > 0 && packets_->pinnedColumnBoundary() != frozen) packets_->setPinnedColumnBoundary(frozen);
    if (closing) return;
    auto *cf = capture_.capFile();
    if (cf && cf->dfcode && QByteArrayView(dfilter_text(cf->dfcode)).contains("anettrace"))
        cf_filter_packets(cf, cf->dfilter, true);
    packets_->redrawVisiblePacketsDontSelectCurrent();
}
