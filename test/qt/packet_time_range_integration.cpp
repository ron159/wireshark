/* SPDX-License-Identifier: GPL-2.0-or-later */
#define main wireshark_application_main
#include "ui/qt/main.cpp"
#undef main

#include "ui/qt/packet_list.h"
#include "ui/qt/widgets/packet_time_range.h"
#include "ui/qt/widgets/pinned_column_view.h"
#include "ui/qt/widgets/pinned_row_view.h"
#include <epan/frame_data_sequence.h>
#include <QCheckBox>
#include <QDir>
#include <QKeyEvent>
#include <QLabel>
#include <QMouseEvent>
#include <QPushButton>
#include <QTimer>

namespace {
void require(bool result, const char *message)
{
    if (!result) qFatal("%s", message);
    fprintf(stderr, "PASS: %s\n", message);
}

void settle()
{
    for (int i = 0; i < 4; ++i) {
        QCoreApplication::sendPostedEvents(nullptr, QEvent::MetaCall);
        QCoreApplication::processEvents();
    }
}

void key(QWidget *view, Qt::Key code, Qt::KeyboardModifiers modifiers = {})
{
    // A command-line Cocoa test may remain in the background. Give Qt
    // a logical active window so the shortcut map can dispatch the event.
    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    QApplication::setActiveWindow(view->window());
    QT_WARNING_POP
    view->setFocus();
    QKeyEvent press(QEvent::KeyPress, code, modifiers);
    QApplication::sendEvent(view, &press);
    QKeyEvent release(QEvent::KeyRelease, code, modifiers);
    QApplication::sendEvent(view, &release);
    settle();
}

void click(QTreeView *view, int row, Qt::KeyboardModifiers mods = {})
{
    auto index = view->model()->index(row, 0);
    auto *viewport = view->viewport();
    view->scrollTo(index);
    settle();
    auto pos = view->visualRect(index).center();
    if (!view->indexAt(pos).isValid()) qFatal("No packet at click position");
    QMouseEvent press(QEvent::MouseButtonPress, pos, viewport->mapToGlobal(pos),
                      Qt::LeftButton, Qt::LeftButton, mods);
    QMouseEvent release(QEvent::MouseButtonRelease, pos, viewport->mapToGlobal(pos),
                        Qt::LeftButton, Qt::NoButton, mods);
    QApplication::sendEvent(viewport, &press);
    QApplication::sendEvent(viewport, &release);
    settle();
}

void run()
{
    auto *cf = CaptureFile::globalCapFile();
    if (!mainApp || !mainApp->isInitialized() || !cf->current_frame || cf->read_lock) {
        QTimer::singleShot(20, run);
        return;
    }
    auto *window = qobject_cast<WiresharkMainWindow *>(mainApp->mainWindow());
    auto *packets = window->findChild<PacketList *>();
    auto *bar = window->findChild<PacketTimeRange *>();
    auto *start = window->findChild<QAction *>("actionSelectPacketTimeRange");
    auto *undo = window->findChild<QAction *>("actionRestoreTimeRange");
    auto *button = window->findChild<QPushButton *>("timeRangeButton");
    auto *keep = window->findChild<QCheckBox *>("timeRangeKeep");
    require(packets && bar && start && undo && button && keep && start->isEnabled(),
            "Expose the range action for an open capture");
    auto filter = [&](const QString &text) {
        window->setDisplayFilter(text, FilterAction::ActionApply, FilterAction::ActionTypePlain);
        settle();
    };
    auto displayed = [&] {
        QList<int> numbers;
        for (unsigned n = 1; n <= cf->count; ++n) {
            auto *frame = frame_data_sequence_find(cf->provider.frames, n);
            if (frame->passed_dfilter) numbers << static_cast<int>(n);
        }
        return numbers;
    };
    auto tap = [&](unsigned frame) {
        for (int i = 0; i < packets->model()->rowCount(); ++i) {
            auto *f = packets->getFDataForRow(i);
            if (f && f->num == frame) { click(packets, i); return; }
        }
        qFatal("Could not find frame %u", frame);
    };
    auto image = [&](const QString &name) {
        auto dir = qEnvironmentVariable("WS_RANGE_IMAGES");
        if (!dir.isEmpty()) bar->parentWidget()->grab().save(QDir(dir).filePath(name));
    };
    auto begin = [&] {
        key(packets, Qt::Key_R, Qt::ControlModifier | Qt::AltModifier);
        require(start->isChecked() && bar->isVisible(), "Ctrl+Alt+R starts two-click mode");
    };
    begin();
    tap(2);
    require(!cf->dfilter && cf->displayed_count == 9 && start->isChecked(), "First click keeps all packets");
    image("range-start.png");
    tap(1);
    require(displayed() == QList<int>({1, 2, 4, 5}) && undo->isEnabled() && !start->isChecked(),
            "Reverse endpoints include timestamps outside the rows between them");
    const auto applied = window->captureFile()->displayFilter();
    require(applied.contains("1700000000.000000101") && applied.contains("1700000000.000000103"),
            "Do not round adjacent nanoseconds");
    require(bar->findChild<QLabel *>("timeRangePrompt")->text().contains("0.000000002"), "Show the exact span");
    image("range-result.png");
    button->click();
    settle();
    require(!cf->dfilter && cf->displayed_count == 9 && !bar->isVisible(), "Restore the unfiltered list");
    begin();
    tap(1);
    key(packets, Qt::Key_Escape);
    require(!start->isChecked() && !bar->isVisible() && !cf->dfilter, "Escape cancels without filtering");
    tap(3);
    require(cf->current_frame && cf->current_frame->num == 3 && !cf->dfilter, "Ordinary click still selects a packet");
    begin();
    tap(3);
    tap(3);
    require(displayed() == QList<int>({3}), "Two endpoints can be the same packet");
    undo->trigger();
    settle();

    packets->sortByColumn(0, Qt::DescendingOrder);
    settle();
    require(packets->getFDataForRow(0)->num == 9, "Packet list is sorted by descending frame number");
    begin();
    tap(5);
    tap(1);
    require(displayed() == QList<int>({1, 5}), "Both packets at a tied timestamp survive a sorted range");
    undo->trigger();
    settle();
    packets->sortByColumn(0, Qt::AscendingOrder);
    const auto scope = QStringLiteral("udp || frame.number == 7");
    filter(scope);
    begin();
    require(keep->isVisible() && keep->isChecked(), "Offer to keep the applied display filter");
    tap(1);
    tap(2);
    require(displayed() == QList<int>({1, 2, 5}), "Parenthesize an existing disjunction");
    button->click();
    settle();
    require(window->captureFile()->displayFilter() == scope, "Restore the previous expression");
    begin();
    keep->click();
    tap(1);
    tap(2);
    require(displayed() == QList<int>({1, 2, 4, 5}), "Allow all protocols in the selected interval");
    filter("tcp");
    require(!bar->isVisible() && !undo->isEnabled(), "An external filter replaces the range undo");
    filter({});
    require(cf_goto_frame(cf, 1, true), "Select a display-filter reference");
    filter("frame.number <= $frame.number + 2");
    require(cf->displayed_count == 3, "Bind the field reference");
    begin();
    tap(2);
    tap(1);
    require(displayed() == QList<int>({1, 2}), "The range must preserve the original bound membership");
    undo->trigger();
    settle();
    require(displayed() == QList<int>({1, 2, 3}), "Restore the exact bound packet set");
    filter({});
    packets->setPinnedColumnBoundary(1);
    settle();
    auto *frozen = packets->findChild<PinnedColumnView *>();
    require(frozen && frozen->isVisible(), "Frozen first column exists");
    begin();
    click(frozen, 1);
    click(frozen, 0);
    require(displayed() == QList<int>({1, 2, 4, 5}), "Choose endpoints in the frozen column overlay");
    undo->trigger();
    settle();
    packets->setPinnedColumnBoundary(0);
    tap(2);
    packets->pinSelectedRows();
    settle();
    PinnedRowView *pinned = nullptr;
    for (auto *v : window->findChildren<PinnedRowView *>()) if (v->isVisible()) pinned = v;
    require(pinned && pinned->model()->rowCount() == 1, "A single pinned row exists");
    begin();
    click(pinned, 0);
    tap(1);
    require(displayed() == QList<int>({1, 2, 4, 5}), "Choose one pinned row and one ordinary row");
    filter({});
    begin();
    tap(1);
    const auto path = window->captureFile()->filePath();
    require(window->openCaptureFile(path), "Reopen capture");
    settle();
    require(!start->isChecked() && !bar->isVisible() && !undo->isEnabled(), "No stale endpoints after reopen");
    QCoreApplication::exit(0);
}
void schedule() { QTimer::singleShot(0, run); }
}

Q_COREAPP_STARTUP_FUNCTION(schedule)
int main(int argc, char **argv) { return wireshark_application_main(argc, argv); }
