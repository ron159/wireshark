/* SPDX-License-Identifier: GPL-2.0-or-later */
#define main wireshark_application_main
#include "ui/qt/main.cpp"
#undef main

#include "ui/qt/tcp_stream_dialog.h"
#include "ui/qt/io_graph_dialog.h"
#include "ui/qt/conversation_dialog.h"
#include "ui/qt/models/atap_data_model.h"
#include "ui/qt/widgets/traffic_tab.h"
#include "ui/qt/sequence_dialog.h"
#include "ui/qt/sequence_diagram.h"

#include <QCheckBox>
#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QToolTip>
#include <QHeaderView>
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
    if (text == "Go to acknowledging frame") {
        const auto actions = menu->actions();
        require(actions.size() >= 2 && actions.at(0)->text() == "Go to data frame"
                && actions.at(1)->text() == text && actions.at(0)->isVisible(),
                "Put both frame actions at the top of the RTT menu");
    }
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

void shortcut(QWidget *widget, QKeyCombination combination)
{
    // Cocoa may leave an automated process in the background. Set Qt's logical
    // active window so shortcut matching runs exactly as it does in a focused dialog.
    QT_WARNING_PUSH
    QT_WARNING_DISABLE_DEPRECATED
    QApplication::setActiveWindow(widget->window());
    QT_WARNING_POP
    widget->setFocus();
    QKeyEvent press(QEvent::KeyPress, combination.key(), combination.keyboardModifiers());
    QApplication::sendEvent(widget, &press);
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

void checkConversations(MainWindow *window)
{
    auto *cf = CaptureFile::globalCapFile();
    const QString filter = QStringLiteral("tcp || udp");
    window->setDisplayFilter(filter, FilterAction::ActionApply, FilterAction::ActionTypePlain);
    waitFor([&] { return QString::fromUtf8(cf->dfilter) == filter; }, "Apply packet-list filter before opening conversations");
    window->findChild<QAction *>("actionStatisticsConversations")->trigger();
    settle();
    auto *dialog = visibleDialog<ConversationDialog>();
    require(dialog, "Open Statistics > Conversations");
    auto *tabs = dialog->findChild<TrafficTab *>();
    auto selectTab = [&](const char *name) -> QTreeView * {
        for (int i = 0; i < tabs->count(); ++i) {
            if (tabs->tabBar()->tabData(i).value<TabData>().protoId() == proto_get_id_by_filter_name(name)) {
                tabs->setCurrentIndex(i);
                auto *tree = qobject_cast<QTreeView *>(tabs->currentWidget());
                waitFor([&] { return tree && tree->model()->rowCount() > 0; }, "Populate conversation tab");
                return tree;
            }
        }
        qFatal("Missing conversation tab: %s", name);
    };
    auto *udp = selectTab("udp");
    udp->selectAll();
    auto *graph = button(dialog, "TCP Stream Graph…");
    require(!graph->isEnabled(), "Disable TCP graphs for UDP");
    auto *tcp = selectTab("tcp");
    tcp->selectAll();
    require(!graph->isEnabled(), "Disable TCP graphs for multiple streams");
    tcp->clearSelection();
    require(!graph->isEnabled(), "Disable TCP graphs without a selection");
    auto selectStream = [&](unsigned id) -> QModelIndex {
        for (int row = 0; row < tcp->model()->rowCount(); ++row) {
            auto idx = tcp->model()->index(row, 0);
            if (idx.data(ATapDataModel::CONVERSATION_ID).toUInt() != id) continue;
            tcp->selectionModel()->setCurrentIndex(idx, QItemSelectionModel::Rows | QItemSelectionModel::ClearAndSelect);
            return idx;
        }
        qFatal("Missing TCP conversation %u", id);
    };
    selectStream(1);
    const unsigned frame = cf->current_frame->num;
    require(graph->isEnabled(), "Enable graph for a single TCP stream");
    graph->click();
    auto *stream = visibleDialog<TCPStreamDialog>();
    require(stream && stream->findChild<QSpinBox *>("streamNumberSpinBox")->value() == 1 &&
            QString::fromUtf8(cf->dfilter) == filter && cf->current_frame->num == frame,
            "Open selected stream without modifying packet list or filter");
    stream->close();
    settle();
    auto selected = selectStream(0);
    shortcut(tcp, Qt::Key_Space);
    auto *summary = dialog->findChild<QLabel *>("tcpEvidenceSummary");
    require(summary->isVisible() && summary->text().contains("Retransmissions: 1") && summary->text().contains("3 s · probes: 1") &&
            summary->text().contains("Reopened in frame 12"), "Show zero-window duration, probe and reopening frame");
    auto *frames = summary->parentWidget()->findChild<QComboBox *>();
    const int probe = frames->findData(10);
    require(probe >= 0 && frames->itemText(probe).contains("probe"), "List the zero-window probe frame");
    frames->activated(probe);
    require(cf->current_frame->num == 10, "Go to the zero-window probe");
    summary->linkActivated("12");
    require(cf->current_frame->num == 12, "Go to the reopening frame");
    auto *proxy = qobject_cast<QAbstractProxyModel *>(tcp->model());
    auto start = proxy->mapFromSource(proxy->mapToSource(selected).siblingAtColumn(ConversationDataModel::CONV_COLUMN_START));
    require(start.isValid(), "Start column is visible");
    const auto span = start.data(ATapDataModel::TIMELINE_DATA).value<timeline_span>();
    quint64 ab = 0, ba = 0;
    for (const auto &bin : span.activity.buckets) { ab += bin[0]; ba += bin[1]; }
    require(ab && ba && span.activity.buckets.size() <= 64, "Record directional timeline traffic");
    tcp->scrollTo(start);
    settle();
    const QRect cell = tcp->visualRect(start).intersected(tcp->viewport()->rect());
    require(cell.width() > QApplication::startDragDistance() * 2, "Expose the timeline in the table");
    auto first = QPoint(cell.left() + 2, cell.center().y()), last = QPoint(cell.right() - 2, cell.center().y());
    QHelpEvent hover(QEvent::ToolTip, first, tcp->viewport()->mapToGlobal(first));
    QApplication::sendEvent(tcp->viewport(), &hover);
    require(QToolTip::text().contains("A → B") && QToolTip::text().contains("B → A"), "Hover a timeline bin");
    QToolTip::hideText();
    QString childFilter;
    QCPRange requested;
    QObject::connect(dialog, &ConversationDialog::graphTimeRange, dialog, [&](const QString &scope, double a, double b) {
        childFilter = scope;
        requested = QCPRange(a, b);
    });
    auto pointer = [&](QPoint pos, QEvent::Type type, Qt::MouseButton button, Qt::MouseButtons buttons) {
        QMouseEvent event(type, pos, tcp->viewport()->mapToGlobal(pos), button, buttons, Qt::NoModifier);
        QApplication::sendEvent(tcp->viewport(), &event);
    };
    pointer(last, QEvent::MouseButtonPress, Qt::LeftButton, Qt::LeftButton);
    pointer(first, QEvent::MouseMove, Qt::NoButton, Qt::LeftButton);
    pointer(first, QEvent::MouseButtonRelease, Qt::LeftButton, Qt::NoButton);
    auto *io = visibleDialog<IOGraphDialog>();
    require(io && childFilter.contains("tcp.stream == 0") && childFilter.contains(filter), "Open scoped timeline selection");
    require(io->graphCount() == 1, "Open only the dragged conversation despite existing profile curves");
    auto *plot = io->findChild<QCustomPlot *>("ioPlot");
    waitFor([&] {
        for (int i = 0; i < plot->graphCount(); ++i) {
            auto *curve = plot->graph(i);
            if (curve->name() == childFilter && curve->dataCount() > 0) return true;
        }
        return false;
    }, "Draw the selected stream");
    require(requested.lower < requested.upper && plot->xAxis->range() == requested &&
            QString::fromUtf8(cf->dfilter) == filter, "Keep dragged time range and packet-list filter");
    io->setCaptureRange(2.9, 3.1);
    require(io->findChild<QComboBox *>("intervalComboBox")->currentData().toInt() <= 50000 &&
            plot->xAxis->range() == QCPRange(2.9, 3.1), "Resolve a subsecond conversation burst");
    io->close();
    settle();
    auto *limit = dialog->findChild<QCheckBox *>("displayFilterCheckBox");
    limit->setChecked(false);
    window->setDisplayFilter("udp", FilterAction::ActionApply, FilterAction::ActionTypePlain);
    waitFor([&] { return QString::fromUtf8(cf->dfilter) == "udp" && cf->current_frame; }, "Filter the packet list to UDP");
    selectStream(1);
    const auto udpFrame = cf->current_frame->num;
    graph->click();
    stream = visibleDialog<TCPStreamDialog>();
    require(stream && stream->findChild<QSpinBox *>("streamNumberSpinBox")->value() == 1 &&
            QString::fromUtf8(cf->dfilter) == "udp" && cf->current_frame->num == udpFrame,
            "Open a TCP conversation even when the packet list only contains UDP");
    stream->close();
    dialog->close();
    settle();
    window->setDisplayFilter({}, FilterAction::ActionApply, FilterAction::ActionTypePlain);
    window->findChild<QAction *>("actionStatisticsIOGraph")->trigger();
    auto *ordinary = visibleDialog<IOGraphDialog>();
    require(ordinary && ordinary->graphCount() >= 2, "Retain the ordinary I/O graph profile");
    auto *ordinary_plot = ordinary->findChild<QCustomPlot *>("ioPlot");
    for (int i = 0; i < ordinary_plot->graphCount(); ++i)
        require(ordinary_plot->graph(i)->name() != childFilter, "Keep timeline curves out of profile graphs");
    ordinary->close();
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
    io->addGraph(true, false, "Test traffic", "tcp || udp", IOGraph::psLine, IOG_ITEM_UNIT_PACKETS, {}, 0, 1);
    const auto beforePair = io->graphCount();
    button(io, "Add P95/P99")->click();
    button(io, "Add P95/P99")->click();
    require(io->graphCount() == beforePair + 2, "Add the pair once for the same field and filter");
    for (const auto *name : {"P95(frame.time_delta)", "P99(frame.time_delta)"}) {
        waitFor([&] { return graph(name) && graph(name)->dataCount() > 0; }, "Calculate percentile curves");
        const auto data = graph(name)->data();
        const auto sample = data->findBegin(3, false);
        require(sample != data->end() && sample->key == 3 && sample->value == 1, "Nearest-rank percentile");
        const auto tail = data->findBegin(11, false);
        const double expected = QString(name).startsWith("P95") ? 0.000096 : 0.000100;
        require(tail != data->end() && tail->key == 11 && std::abs(tail->value - expected) < 1e-12,
                "Distinguish P95 and P99 in the same bucket");
    }
    auto *p95 = graph("P95(frame.time_delta)");
    auto *p99 = graph("P99(frame.time_delta)");
    require(plot->yAxis2->visible() && p95->valueAxis() == plot->yAxis2 && p99->valueAxis() == plot->yAxis2
            && graph("Test traffic")->valueAxis() == plot->yAxis, "Separate delays from packet counts");
    require(p95->pen().style() != p99->pen().style() && p95->pen().color() != p99->pen().color(),
            "Distinguish percentile curves by style and color");
    mouse(plot, point(plot, 11.8, 1), QEvent::MouseMove);
    auto *ioHint = io->findChild<QLabel *>("hintLabel");
    require(ioHint->text().contains(QStringLiteral("100 μs")) && ioHint->text().contains("102 samples"),
            "Show P99 and its sample count for the same bucket, including its right half");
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
    auto *order = range->findChild<QComboBox *>("conversationSort");
    order->setCurrentIndex(order->findText("Largest rate increase (B − A)"));
    require(ranking->currentItem()->data(Qt::UserRole).toUInt() == 1 &&
            ranking->item(0, 4)->text() == "B only" && ranking->item(0, 2)->text().toDouble() == 9506,
            "Preserve selection and show normalized rates for B-only traffic");
    auto *search = range->findChild<QLineEdit *>("conversationSearch");
    shortcut(ranking, QKeySequence(QKeySequence::Find)[0]);
    require(search->isVisible(), "Open conversation search with the platform Find shortcut");
    search->setText("tcp.stream == 1");
    require(ranking->rowCount() == 1 && ranking->item(0, 0)->data(Qt::UserRole).toUInt() == 1, "Find stream by filter");
    search->setText("51001");
    require(ranking->rowCount() == 1 && ranking->item(0, 4)->text() == "B only", "Find UDP by port");
    search->setText("no matching stream");
    require(ranking->rowCount() == 0, "Show empty search result");
    shortcut(search, Qt::Key_Escape);
    require(!search->isVisible() && range->isVisible() && ranking->rowCount() == 3, "Escape clears search without closing ranking");
    order->setCurrentIndex(0);
    ranking->setCurrentCell(1, 0);
    button(range, "Open TCP graph")->click();
    settle();
    auto *stream = visibleDialog<TCPStreamDialog>();
    require(stream && stream->findChild<QSpinBox *>("streamNumberSpinBox")->value() == 1, "Open the ranked stream");
    require(range->isVisible() && ranking->currentRow() == 1, "Keep the ranking and selected conversation open");
    require(stream->findChild<QCustomPlot *>("streamPlot")->xAxis->range() == QCPRange(9, 13)
            && stream->findChild<QLabel *>("measurementLabel")->text().contains("A = 9"),
            "Carry capture-relative time and measurement cursors into the TCP graph");
    stream->close();
    settle();
    auto *cf = CaptureFile::globalCapFile();
    button(range, "Show conversation packets (7)")->click();
    settle();
    require(cf->displayed_count == 7 && QString::fromUtf8(cf->dfilter).contains("tcp.stream == 1"),
            "Apply the selected conversation as well as the interval");
    button(io, "Undo range filter")->click();
    settle();
    range = inspect(9.2, 12.6);
    tabs = range->findChild<QTabWidget *>();
    tabs->setCurrentIndex(tabs->count() - 1);
    button(range, "Show conversation packets (101)")->click();
    settle();
    require(cf->displayed_count == 101 && QString::fromUtf8(cf->dfilter).contains("udp.stream == 0"),
            "Show only the 101 UDP packets in the selected conversation");
    button(io, "Undo range filter")->click();
    settle();
    range = inspect(9.2, 12.6);
    button(range, "Show interval packets (109)")->click();
    settle();
    require(cf->displayed_count == 109, "Show all 109 packets in the selected interval");
    button(io, "Undo range filter")->click();
    settle();
    range = inspect(2.2, 5.7);
    button(range, "Show interval packets (7)")->click();
    settle();
    require(cf->displayed_count == 7 && QString::fromUtf8(cf->dfilter).contains("frame.time_delta"),
            "Apply the selected curve and half-open interval filter");
    button(io, "Undo range filter")->click();
    settle();
    require(cf->displayed_count == cf->count, "Restore earlier packet-list filter");
    range = inspect(10.2, 12.6);
    button(range, "Replace baseline A")->click();
    settle();
    range = inspect(2.2, 5.7);
    tabs = range->findChild<QTabWidget *>();
    tabs->setCurrentIndex(tabs->count() - 1);
    ranking = range->findChild<QTableWidget *>("conversationRanking");
    order = range->findChild<QComboBox *>("conversationSort");
    order->setCurrentIndex(order->findText("Largest rate increase (B − A)"));
    require(ranking->item(0, 4)->text() == "B only" && ranking->item(0, 2)->text().toDouble() == 1596,
            "Divide 798 bytes in B by its four seconds");
    require(ranking->item(2, 4)->text() == "A only" && std::abs(ranking->item(2, 1)->text().toDouble() - 4753 * 8. / 3) < 0.1,
            "Divide UDP traffic in A by its own three seconds");
    ranking->setCurrentCell(2, 0);
    button(range, "Show packets in A (101)")->click();
    settle();
    require(cf->displayed_count == 101, "Open the baseline packets of an A-only conversation");
    button(io, "Undo range filter")->click();
    settle();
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
    io->findChild<QAction *>("actionTimeOfDay")->trigger();
    io->addGraph(true, false, "UDP", "udp", IOGraph::psLine, IOG_ITEM_UNIT_PACKETS, {}, 0, 1);
    button(io, "Add P95/P99")->click();
    auto *table = io->findChild<QTreeView *>("graphUat");
    const int last = table->currentIndex().row();
    plot->xAxis->setRange(10, 12);
    plot->replot();
    for (int row : {last - 1, last}) {
        table->setCurrentIndex(table->model()->index(row, 0));
        waitFor([&] {
            mouse(plot, point(plot, 11.8, 1), QEvent::MouseMove);
            return ioHint->text().contains("100 samples") &&
                    ioHint->text().contains(row == last ? QStringLiteral("99 μs") : QStringLiteral("95 μs"));
        }, "Read P95 and P99 for the original 100 UDP samples");
    }
    const auto source = table->currentIndex();
    const auto original_color = source.siblingAtColumn(colColor).data(Qt::DecorationRole);
    table->selectionModel()->select(source, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    require(QMetaObject::invokeMethod(io, "copyClicked"), "Duplicate the selected curve");
    const auto copy = table->currentIndex();
    require(copy.row() != source.row() && copy.siblingAtColumn(colColor).data(Qt::DecorationRole) != original_color
            && copy.siblingAtColumn(colDFilter).data() == source.siblingAtColumn(colDFilter).data()
            && copy.siblingAtColumn(colYField).data() == source.siblingAtColumn(colYField).data(),
            "Use a distinct color while retaining the original filter and field");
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
    QPointer<QRadioButton> measure = dialog->findChild<QRadioButton *>("measureRadio");
    measure->click();
    key(plot, Qt::Key_Return);
    require(measure && !measure->isChecked() && summary->isVisible() && hint->text().contains("pan"),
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
    require(hint->text().contains("Data frame 4</a>") && cf->current_frame->num == 4, "Select RTT data frame");
    mouse(plot, plot->axisRect()->rect().center(), QEvent::MouseMove);
    require(hint->text().contains("ACK frame 7</a>"), "Keep selected frame links reachable off the point");
    hint->linkActivated("ack");
    require(cf->current_frame->num == 7, "Follow the visible ACK link");
    hint->linkActivated("data");
    require(cf->current_frame->num == 4, "Follow the visible data link");
    menuAction(plot, point(plot, sample->key, sample->value), "Go to acknowledging frame");
    require(cf->current_frame->num == 7, "Select the ACK of the same sample");
    dialog->close();
    settle();
    checkFlow(window);
    checkIO(window);
    checkConversations(window);
    QCoreApplication::exit(0);
}

void schedule() { QTimer::singleShot(0, run); }
}

Q_COREAPP_STARTUP_FUNCTION(schedule)
int main(int argc, char **argv) { return wireshark_application_main(argc, argv); }
