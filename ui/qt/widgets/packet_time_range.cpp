/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include "packet_time_range.h"
#include "packet_list_pane.h"
#include "pinned_column_view.h"
#include "pinned_row_view.h"
#include "ui/qt/packet_list.h"
#include "ui/qt/wireshark_main_window.h"
#include <epan/dfilter/dfilter.h>
#include <epan/frame_data_sequence.h>
#include <QAbstractProxyModel>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QMenu>
#include <QMouseEvent>
#include <QPushButton>
#include <QShortcut>
#include <QToolButton>
#include <QVBoxLayout>

namespace {
QString timestampText(const nstime_t &value)
{
    char text[NSTIME_UNIX_BUFSIZE];
    nstime_to_unix(text, sizeof text, &value);
    return QString::fromLatin1(text);
}
}

PacketTimeRange::PacketTimeRange(WiresharkMainWindow *window, PacketListPane *pane) :
    QWidget(pane), window_(window)
{
    setObjectName("packetTimeRange");
    auto *menu = window->findChild<QMenu *>("menuAnalyze");
    auto *anchor = window->findChild<QAction *>("actionAnalyzeApplyAsColumn");
    pick_ = new QAction(tr("Select Packet Time Range"), window);
    pick_->setObjectName("actionSelectPacketTimeRange");
    pick_->setShortcut(QKeySequence(Qt::CTRL | Qt::ALT | Qt::Key_R));
    pick_->setCheckable(true);
    undo_ = new QAction(tr("Restore Filter Before Time Range"), window);
    undo_->setObjectName("actionRestoreTimeRange");
    menu->insertAction(anchor, pick_);
    menu->insertAction(anchor, undo_);
    menu->insertSeparator(anchor);
    escape_ = new QShortcut(QKeySequence(Qt::Key_Escape), window);

    auto *box = new QHBoxLayout(this);
    box->setContentsMargins(8, 2, 6, 2);
    prompt_ = new QLabel(this);
    prompt_->setObjectName("timeRangePrompt");
    prompt_->setTextFormat(Qt::PlainText);
    prompt_->setWordWrap(true);
    keep_ = new QCheckBox(tr("Keep current filter"), this);
    keep_->setObjectName("timeRangeKeep");
    button_ = new QPushButton(this);
    button_->setObjectName("timeRangeButton");
    dismiss_ = new QToolButton(this);
    dismiss_->setText(QStringLiteral("×"));
    dismiss_->setAutoRaise(true);
    dismiss_->setToolTip(tr("Dismiss and keep this filter"));
    box->addWidget(prompt_, 1);
    box->addWidget(keep_);
    box->addWidget(button_);
    box->addWidget(dismiss_);
    static_cast<QVBoxLayout *>(pane->layout())->insertWidget(0, this);

    // The main view, frozen columns and pinned rows use different proxies.
    // Take clicks from the view that actually received them, without
    // changing selection, opening packet dialogs or triggering cell links.
    for (auto *view : pane->findChildren<QTreeView *>()) {
        if (view == pane->packetList() || qobject_cast<PinnedColumnView *>(view) || qobject_cast<PinnedRowView *>(view))
            view->viewport()->installEventFilter(this);
    }
    connect(pick_, &QAction::triggered, this, [this, pane](bool checked) {
        auto *cf = window_->captureFile()->capFile();
        if (!checked || !cf || cf->read_lock) { stopPicking(); return; }
        keep_->setChecked(true);
        pane->packetList()->setFocus(Qt::ShortcutFocusReason);
        updateControls();
    });
    connect(escape_, &QShortcut::activated, this, &PacketTimeRange::stopPicking);
    connect(undo_, &QAction::triggered, this, &PacketTimeRange::restore);
    connect(button_, &QPushButton::clicked, this, [this] {
        if (pick_->isChecked()) stopPicking();
        else restore();
    });
    connect(dismiss_, &QToolButton::clicked, this, &QWidget::hide);
    connect(window_->captureFile(), &CaptureFile::captureEvent, this, [this](CaptureEvent e) {
        if ((e.captureContext() == CaptureEvent::File && e.eventType() == CaptureEvent::Closing) ||
                (e.captureContext() == CaptureEvent::Reload && e.eventType() == CaptureEvent::Started)) {
            clearRange();
            pick_->setEnabled(false);
        } else if (e.eventType() == CaptureEvent::Finished || e.eventType() == CaptureEvent::Started) {
            const auto *cf = window_->captureFile()->capFile();
            pick_->setEnabled(cf && cf->count);
            if (pick_->isChecked() && e.captureContext() == CaptureEvent::Rescan) stopPicking();
        }
    });
    connect(window_, &MainWindow::displayFilterSuccess, this, [this](bool success) {
        if (!success || window_->captureFile()->displayFilter() != applied_) clearRange();
        else if (pick_->isChecked()) stopPicking();
    });
    updateControls();
}

void PacketTimeRange::updateControls()
{
    const auto *cf = window_->captureFile()->capFile();
    const bool picking = pick_->isChecked();
    const bool canUndo = !applied_.isEmpty() && !picking;
    pick_->setEnabled(cf && cf->count);
    escape_->setEnabled(picking);
    undo_->setEnabled(canUndo);
    keep_->setVisible(picking && cf && cf->dfcode);
    dismiss_->setVisible(canUndo);
    button_->setText(picking ? tr("Cancel (Esc)") : tr("Restore Filter"));
    if (picking) {
        prompt_->setText(first_ ? tr("Frame %1 selected. Click the other endpoint, earlier or later.").arg(first_)
                               : tr("Click the first of two packets. Both endpoints are included."));
    } else {
        prompt_->setText(rangeLabel_);
    }
    setVisible(picking || canUndo);
}

void PacketTimeRange::stopPicking()
{
    pick_->setChecked(false);
    first_ = pressed_ = 0;
    updateControls();
}

void PacketTimeRange::clearRange()
{
    original_.clear();
    applied_.clear();
    rangeLabel_.clear();
    stopPicking();
}

void PacketTimeRange::restore()
{
    auto *capture = window_->captureFile();
    if (!capture->capFile() || capture->capFile()->read_lock || applied_.isEmpty()) return;
    if (capture->displayFilter() != applied_) { clearRange(); return; }
    const auto previous = original_;
    clearRange();
    window_->setDisplayFilter(previous, FilterAction::ActionApply, FilterAction::ActionTypePlain);
}

bool PacketTimeRange::eventFilter(QObject *watched, QEvent *event)
{
    if (!pick_->isChecked()) return false;
    if (event->type() == QEvent::MouseMove && pressed_) return true;
    if (event->type() != QEvent::MouseButtonPress && event->type() != QEvent::MouseButtonRelease &&
            event->type() != QEvent::MouseButtonDblClick) return false;
    auto *mouse = static_cast<QMouseEvent *>(event);
    if (mouse->button() != Qt::LeftButton) return false;
    auto *view = qobject_cast<QTreeView *>(watched->parent());
    if (!view) return false;
    const auto pos = mouse->position().toPoint();
    const auto index = view->indexAt(pos);
    auto *proxy = qobject_cast<const QAbstractProxyModel *>(index.model());
    // PacketListModel source rows are in physical frame order, regardless
    // of sorting, filtering, or a pinned row's position in its own strip.
    const auto source = proxy ? proxy->mapToSource(index) : QModelIndex();
    const auto number = source.isValid() ? static_cast<quint32>(source.row() + 1) : 0;
    if (event->type() != QEvent::MouseButtonRelease) {
        if (mouse->modifiers() != Qt::NoModifier || !number) return false;
        pressed_ = number;
        position_ = pos;
        return true;
    }
    if (!pressed_) return false;
    const auto pressed = pressed_;
    pressed_ = 0;
    if (number == pressed && (position_ - pos).manhattanLength() < QApplication::startDragDistance())
        selectEndpoint(pressed);
    return true;
}

void PacketTimeRange::selectEndpoint(quint32 number)
{
    auto *capture = window_->captureFile();
    auto *cf = capture->capFile();
    if (!cf || cf->read_lock || !cf->provider.frames) return;
    const auto *frame = frame_data_sequence_find(cf->provider.frames, number);
    if (!frame || !frame->has_ts) {
        prompt_->setText(tr("This packet has no timestamp. Choose another packet."));
        return;
    }
    if (keep_->isChecked() && cf->dfcode && !frame->passed_dfilter && !frame->ref_time) {
        prompt_->setText(tr("This pinned packet is filtered out. Uncheck “Keep current filter” to include it."));
        return;
    }
    if (!first_) {
        first_ = number;
        updateControls();
        return;
    }
    const auto *first = frame_data_sequence_find(cf->provider.frames, first_);
    if (!first || !first->has_ts) { stopPicking(); return; }
    if (keep_->isChecked() && cf->dfcode && !first->passed_dfilter && !first->ref_time) {
        prompt_->setText(tr("This pinned packet is filtered out. Uncheck “Keep current filter” to include it."));
        return;
    }
    if (nstime_cmp(&first->abs_ts, &frame->abs_ts) > 0) std::swap(first, frame);
    const QString interval = QStringLiteral("frame.time_epoch >= %1 && frame.time_epoch <= %2")
            .arg(timestampText(first->abs_ts), timestampText(frame->abs_ts));
    const QString scope = capture->displayedPacketFilter();
    const auto expanded = cf->dfcode ? QString::fromUtf8(dfilter_text(cf->dfcode)) : QString();
    original_ = expanded.contains('$') || expanded.contains(QStringLiteral("frame.time_delta_displayed"))
            ? scope : capture->displayFilter();
    applied_ = keep_->isChecked() && !scope.isEmpty()
            ? QStringLiteral("(%1) && (%2)").arg(scope, interval) : interval;
    nstime_t delta;
    nstime_delta(&delta, &frame->abs_ts, &first->abs_ts);
    rangeLabel_ = tr("Time range from frame %1 to frame %2, inclusive · %3 s")
            .arg(first->num).arg(frame->num).arg(timestampText(delta));
    if (cf->ref_time_count) rangeLabel_ += tr(" · Time references remain visible");
    stopPicking();
    window_->setDisplayFilter(applied_, FilterAction::ActionApply, FilterAction::ActionTypePlain);
}
