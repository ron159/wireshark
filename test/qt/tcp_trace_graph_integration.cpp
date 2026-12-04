/* SPDX-License-Identifier: GPL-2.0-or-later */
#define main wireshark_application_main
#include "ui/qt/main.cpp"
#undef main

#include "ui/qt/tcp_stream_dialog.h"
#include "ui/qt/io_graph_dialog.h"
#include "ui/qt/sequence_dialog.h"
#include "ui/qt/sequence_diagram.h"

#include <QCheckBox>
#include <QComboBox>
#include <QLabel>
#include <QRadioButton>
#include <QTableWidget>
#include <QTabWidget>
#include <QSpinBox>
#include <QPushButton>

namespace {
void require(bool ok, const char *message)
{
    if (!ok)
        qFatal("%s", message);
}

QPoint point(QCustomPlot *plot, double time, double seq)
{
    return {qRound(plot->xAxis->coordToPixel(time)), qRound(plot->yAxis->coordToPixel(seq))};
}

void mouse(QCustomPlot *plot, QPoint pos, QEvent::Type type)
{
    const auto button = type == QEvent::MouseMove ? Qt::NoButton : Qt::LeftButton;
    QMouseEvent event(type, pos, plot->mapToGlobal(pos), button,
                      type == QEvent::MouseButtonPress ? button : Qt::NoButton, Qt::NoModifier);
    QApplication::sendEvent(plot, &event);
}

void click(QCustomPlot *plot, QPoint pos)
{
    mouse(plot, pos, QEvent::MouseButtonPress);
    mouse(plot, pos, QEvent::MouseButtonRelease);
    QCoreApplication::processEvents();
}

void menuAction(QCustomPlot *plot, QPoint pos, const QString &text)
{
    plot->customContextMenuRequested(pos);
    auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget());
    require(menu, "Expected graph context menu");
    for (auto *action : menu->actions()) {
        if (action->text() == text && action->isVisible() && action->isEnabled()) {
            menu->hide();
            action->trigger();
            QCoreApplication::processEvents();
            return;
        }
    }
    qFatal("Expected available graph action: %s", qPrintable(text));
}

void settle()
{
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    QCoreApplication::processEvents();
}

void waitFor(const std::function<bool()> &ready, const char *message)
{
    QElapsedTimer timer;
    timer.start();
    while (!ready() && timer.elapsed() < 6000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 30);
        QThread::msleep(5);
    }
    require(ready(), message);
}

void key(QWidget *widget, Qt::Key pressed)
{
    QKeyEvent event(QEvent::KeyPress, pressed, Qt::NoModifier);
    QApplication::sendEvent(widget, &event);
    settle();
}

QPushButton *button(QWidget *widget, const QString &label)
{
    for (auto *b : widget->findChildren<QPushButton *>())
        if (b->text() == label && b->isVisible()) return b;
    qFatal("Expected button: %s", qPrintable(label));
}

template<class T>
T *visibleDialog()
{
    for (auto *widget : QApplication::topLevelWidgets())
        if (auto *dialog = qobject_cast<T *>(widget); dialog && dialog->isVisible()) return dialog;
    return nullptr;
}

void checkFlow(QWidget *window)
{
    window->findChild<QAction *>("actionStatisticsFlowGraph")->trigger();
    settle();
    auto *flow = visibleDialog<SequenceDialog>();
    require(flow && flow->isVisible(), "Open flow graph");
    auto *types = flow->findChild<QComboBox *>("flowComboBox");
    types->setCurrentIndex(types->findText("TCP Flows"));
    types->activated(types->currentIndex());
    auto *fold = flow->findChild<QCheckBox *>("foldAcks");
    waitFor([&] { return fold->isVisible(); }, "Show Group ACKs for TCP flows");
    auto *plot = flow->findChild<QCustomPlot *>("sequencePlot");
    auto *diagram = plot->findChild<SequenceDiagram *>();
    const int full = diagram->rowCount();
    fold->click();
    require(full == 20 && diagram->rowCount() == 19, "Group only the two ordinary ACKs");
    const auto ticker = qSharedPointerCast<QCPAxisTickerText>(plot->yAxis2->ticker());
    require(ticker->ticks().last().contains("Frames 19–20"), "Show grouped frame range");
    const QPoint group(plot->axisRect()->rect().center().x(), qRound(plot->yAxis->coordToPixel(18)));
    mouse(plot, group, QEvent::MouseButtonDblClick);
    require(diagram->rowCount() == full, "Expand an individual ACK group");
    mouse(plot, group, QEvent::MouseButtonDblClick);
    require(diagram->rowCount() == full - 1, "Collapse the expanded ACK group");
    fold->click();
    require(diagram->rowCount() == full, "Restore all flow rows");
    flow->close();
    settle();
}

void checkIO(QWidget *window)
{
    window->findChild<QAction *>("actionStatisticsIOGraph")->trigger();
    settle();
    auto *io = visibleDialog<IOGraphDialog>();
    require(io && io->isVisible(), "Open I/O graph");
    auto *plot = io->findChild<QCustomPlot *>("ioPlot");
    auto *mode = io->findChild<QRadioButton *>("analyzeRadio");
    auto *interval = io->findChild<QComboBox *>("intervalComboBox");
    interval->setCurrentIndex(interval->findData(1000000));
    auto graph = [&](const QString &name) -> QCPGraph * {
        for (int i = 0; i < plot->graphCount(); ++i)
            if (plot->graph(i)->name() == name) return plot->graph(i);
        return nullptr;
    };
    io->addGraph(true, false, "P95 delay", "tcp || udp", IOGraph::psLine, IOG_ITEM_UNIT_CALC_P95,
            "frame.time_delta", 0, 1);
    io->addGraph(true, false, "P99 delay", "tcp || udp", IOGraph::psLine, IOG_ITEM_UNIT_CALC_P99,
            "frame.time_delta", 0, 1);
    for (const auto *name : {"P95 delay", "P99 delay"}) {
        waitFor([&] { return graph(name) && graph(name)->dataCount() > 0; }, "Calculate percentile curves");
        const auto data = graph(name)->data();
        const auto sample = data->findBegin(3, false);
        require(sample != data->end() && sample->key == 3 && sample->value == 1, "Nearest-rank percentile");
        const auto tail = data->findBegin(11, false);
        const double expected = QString(name).startsWith("P95") ? 0.000096 : 0.000100;
        require(tail != data->end() && tail->key == 11 && std::abs(tail->value - expected) < 1e-12,
                "Distinguish P95 and P99 in the same bucket");
    }
    mouse(plot, point(plot, 3.2, 1), QEvent::MouseMove);
    require(io->findChild<QLabel *>("hintLabel")->text().contains("4 samples"), "Count repeated-time observations");
    const auto inspect = [&](double lower, double upper, bool drag = false) {
        plot->xAxis->setRange(lower, upper);
        plot->replot();
        mode->setChecked(true);
        if (drag) {
            auto r = plot->axisRect()->rect();
            QPoint start(r.right() - 3, r.center().y()), end(r.left() + 3, r.center().y());
            mouse(plot, start, QEvent::MouseButtonPress);
            mouse(plot, end, QEvent::MouseMove);
            mouse(plot, end, QEvent::MouseButtonRelease);
            settle();
        } else key(plot, Qt::Key_Return);
        auto *view = io->findChild<QDialog *>("ioRangeDialog");
        require(view && view->isVisible(), "Inspect the selected I/O buckets");
        require(!mode->isChecked(), "Return to pan after range selection");
        return view;
    };
    auto *range = inspect(2.2, 5.7, true);
    require(range->findChild<QLabel *>("rangeSummary")->text().contains("7 packets · 798 bytes"), "Bucket totals");
    button(range, "Set as baseline A")->click();
    settle();
    range = inspect(9.2, 12.6);
    auto *tabs = range->findChild<QTabWidget *>();
    require(tabs->count() == 3, "Compare baseline and current interval");
    tabs->setCurrentIndex(1);
    auto *comparison = tabs->currentWidget()->findChild<QCustomPlot *>();
    require(comparison && comparison->graphCount() == 2 && comparison->xAxis->range().lower == 0,
            "Align both curves to the start of their intervals");
    tabs->setCurrentIndex(2);
    auto *ranking = range->findChild<QTableWidget *>("conversationRanking");
    require(ranking->rowCount() == 3, "Rank TCP and UDP conversations inside the time range");
    require(ranking->item(0, 2)->text() == "101" && !button(range, "Open TCP graph")->isEnabled(),
            "Rank UDP by bytes and offer its supported actions");
    ranking->setCurrentCell(1, 0);
    require(ranking->item(1, 0)->data(Qt::UserRole).toUInt() == 1 &&
            ranking->item(1, 2)->text() == "7", "Rank the second TCP stream ahead of the first");
    button(range, "Open TCP graph")->click();
    settle();
    auto *stream = visibleDialog<TCPStreamDialog>();
    require(stream && stream->findChild<QSpinBox *>("streamNumberSpinBox")->value() == 1, "Open the ranked stream");
    stream->close();
    settle();
    range = inspect(2.2, 5.7);
    button(range, "Show matching packets")->click();
    settle();
    auto *cf = CaptureFile::globalCapFile();
    require(cf->displayed_count == 7 && QString::fromUtf8(cf->dfilter).contains("frame.time_delta"),
            "Apply the selected curve and half-open interval filter");
    button(io, "Undo range filter")->click();
    settle();
    require(cf->displayed_count == cf->count, "Restore earlier packet-list filter");
    range = inspect(2.2, 5.7);
    tabs = range->findChild<QTabWidget *>();
    tabs->setCurrentIndex(tabs->count() - 1);
    const auto before = io->graphCount();
    button(range, "Add curve")->click();
    settle();
    require(io->graphCount() == before + 1, "Overlay a ranked conversation");
    io->findChild<QAction *>("actionTimeOfDay")->trigger();
    range = inspect(1700000002.2, 1700000005.7);
    require(range->findChild<QLabel *>("rangeSummary")->text().contains("2 to 6 s"),
            "Use capture-relative bucket bounds on a time-of-day axis");
    range->reject();
    settle();
    mode->setChecked(true);
    key(plot, Qt::Key_Escape);
    require(!mode->isChecked() && io->isVisible(), "Escape cancels range selection");
    io->close();
}

void run()
{
    auto *cf = CaptureFile::globalCapFile();
    if (!mainApp || !mainApp->isInitialized() || !cf->current_frame) {
        QTimer::singleShot(20, run);
        return;
    }
    mainApp->loadLanguage(QStringLiteral("en"));
    auto *window = mainApp->mainWindow();
    window->findChild<QAction *>("actionStatisticsTcpStreamTcptrace")->trigger();
    QCoreApplication::processEvents();
    auto *dialog = visibleDialog<TCPStreamDialog>();
    require(dialog && dialog->isVisible(), "Expected the TCP stream graph");
    auto *plot = dialog->findChild<QCustomPlot *>("streamPlot");
    auto *hint = dialog->findChild<QLabel *>("hintLabel");
    auto *summary = dialog->findChild<QLabel *>("measurementLabel");
    auto *types = dialog->findChild<QComboBox *>("graphTypeComboBox");
    auto *legend = dialog->findChild<QAction *>("actionLegend");
    legend->trigger();
    dialog->resize(1000, 700);
    plot->xAxis->setRange(-0.5, 12.5);
    plot->yAxis->setRange(-20, 600);
    plot->replot();

    click(plot, point(plot, 3, 460));
    require(cf->current_frame->num == 7 && hint->text().contains("SACK 2"), "Select the second SACK block");
    click(plot, point(plot, 3, 255));
    require(cf->current_frame->num == 5, "Select a data segment at the same timestamp");
    click(plot, point(plot, 3, 255));
    require(cf->current_frame->num == 6 && hint->text().contains("frame 5"), "Cycle to the duplicate");
    menuAction(plot, point(plot, 3, 255), "Go to first captured copy");
    require(cf->current_frame->num == 5, "Jump to the first captured copy");
    click(plot, point(plot, 4, 51));
    require(cf->current_frame->num == 8 && hint->text().contains("Spurious retransmission"), "Select spurious retransmission");
    click(plot, point(plot, 5, 190));
    require(cf->current_frame->num == 9, "Select the vertical ACK step");

    mouse(plot, point(plot, 6.5, 400), QEvent::MouseMove);
    require(hint->text().contains("3 s from frame 9, 1 probes") && hint->text().contains("frame 12"),
            "Show duration, probes and reopening frame");
    menuAction(plot, point(plot, 6.5, 400), "Go to zero-window interval end");
    require(cf->current_frame->num == 12, "Jump to the reopening ACK");
    mouse(plot, point(plot, 11, 400), QEvent::MouseMove);
    require(hint->text().contains("3 s from frame 13") && hint->text().contains("Through end of capture"),
            "Extend open interval to the final UDP frame");

    auto *bands = dialog->findChild<QCheckBox *>("windowBandsCheckBox");
    bands->click();
    mouse(plot, point(plot, 6.5, 400), QEvent::MouseMove);
    require(!hint->text().contains("Receiver zero window"), "Hide window bands");

    auto *events = dialog->findChild<QCheckBox *>("eventsCheckBox");
    QCPGraph *spurious = nullptr;
    for (int i = 0; i < plot->graphCount(); ++i) {
        if (plot->graph(i)->name() == "Spurious retransmission")
            spurious = plot->graph(i);
    }
    require(spurious && spurious->visible() && spurious->dataCount() == 1, "One spurious retransmission marker");
    events->click();
    require(!spurious->visible(), "Hide analysis markers");

    menuAction(plot, point(plot, 8.5, 400), "Set cursor B here");
    menuAction(plot, point(plot, 2.5, 400), "Set cursor A here");
    require(summary->text().contains("ACK advance 300 B") && summary->text().contains("Retransmissions 1"),
            "Measure ACK progress without counting capture duplicates");
    plot->xAxis->setRange(2.25, 8.75);
    const auto range = plot->xAxis->range();
    for (auto type : {GRAPH_RTT, GRAPH_THROUGHPUT, GRAPH_WSCALE, GRAPH_TSEQ_STEVENS, GRAPH_TSEQ_TCPTRACE}) {
        types->setCurrentIndex(types->findData(type));
        require(plot->xAxis->range() == range && summary->text().contains("ACK advance 300 B"), "Preserve time range and cursors");
        if (type == GRAPH_RTT)
            require(summary->text().contains("P50") && summary->text().contains("P99"), "RTT interval percentiles");
        if (type == GRAPH_THROUGHPUT)
            require(summary->text().contains("Payload sent 301 B · repeated 100 B · captured payload acknowledged 200 B"), "Count captured and repeated payload");
        if (type == GRAPH_WSCALE) {
            mouse(plot, point(plot, 3.5, 100), QEvent::MouseMove);
            require(hint->text().contains("At least 90%"), "Highlight near-full receive window");
        }
        if (type == GRAPH_TSEQ_STEVENS) {
            mouse(plot, point(plot, 3.5, 100), QEvent::MouseMove);
            require(hint->text().contains("Idle gap: 1000 ms"), "Show idle gap duration");
        }
    }
    types->setCurrentIndex(types->findData(GRAPH_RTT));
    auto *sequence = dialog->findChild<QCheckBox *>("bySeqNumberCheckBox");
    sequence->click();
    require(!summary->isVisible(), "Hide time cursors on a sequence-number axis");
    sequence->click();
    require(plot->xAxis->range() == range && summary->isVisible(), "Restore time axis after sequence view");
    menuAction(plot, plot->axisRect()->rect().center(), "Clear measurement");
    require(!summary->isVisible(), "Clear both cursors");
    auto *measure = dialog->findChild<QRadioButton *>("measureRadio");
    measure->click();
    key(plot, Qt::Key_Return);
    require(!measure->isChecked() && summary->isVisible() && hint->text().contains("pan"),
            "Measure using the keyboard and restore pan instructions");
    button(dialog, "Clear measurement")->click();
    require(!summary->isVisible(), "Visible clear button removes selection");
    plot->xAxis->setRange(2, 5);
    plot->yAxis->setRange(-0.1, 3);
    plot->replot();
    const auto samples = plot->graph(0)->data();
    require(!samples->isEmpty(), "Provide RTT sample");
    const auto sample = samples->constBegin();
    const auto position = point(plot, sample->key, sample->value);
    click(plot, position);
    require(hint->text().startsWith("Data frame") && cf->current_frame->num == 4, "Select RTT data frame");
    menuAction(plot, point(plot, sample->key, sample->value), "Go to acknowledging frame");
    require(cf->current_frame->num == 7, "Select the ACK of the same sample");
    dialog->close();
    settle();
    checkFlow(window);
    checkIO(window);
    QCoreApplication::exit(0);
}

void schedule() { QTimer::singleShot(0, run); }
}

Q_COREAPP_STARTUP_FUNCTION(schedule)
int main(int argc, char **argv) { return wireshark_application_main(argc, argv); }
