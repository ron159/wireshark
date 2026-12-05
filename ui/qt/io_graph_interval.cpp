/* Wireshark - Network traffic analyzer
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "io_graph_dialog.h"
#include <ui_io_graph_dialog.h>

#include <epan/dissectors/packet-tcp.h>
#include <epan/dissectors/packet-udp.h>
#include <epan/to_str.h>
#include <epan/prefs-int.h>
#include "file.h"
#include "main_application.h"
#include "main_window.h"
#include "utils/plot_theme.h"
#include "widgets/qcp_axis_ticker_si.h"

#include <QHeaderView>
#include <QLineEdit>
#include <QShortcut>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
#include <algorithm>
#include <cmath>

namespace {
using Bins = std::pair<int, int>; // Half-open interval.

using TimeRange = std::pair<double, double>;
struct TrafficCounts {
    uint64_t packets = 0, bytes = 0, retransmissions = 0;
};

struct Contribution {
    QString endpoints;
    uint32_t stream;
    bool tcp;
    TrafficCounts a{}, b{};
    uint32_t last_frame = 0;
};

struct ConversationTap {
    QHash<uint64_t, Contribution> &rows;
    TimeRange current;
    std::optional<TimeRange> baseline;
    bool tcp;
};

tap_packet_status countConversation(void *opaque, packet_info *pinfo, epan_dissect_t *,
                                    const void *payload, tap_flags_t)
{
    auto &tap = *static_cast<ConversationTap *>(opaque);
    const auto *tcp = static_cast<const tcpheader *>(payload);
    const auto *udp = static_cast<const e_udphdr *>(payload);
    const uint32_t stream = tap.tcp ? tcp->th_stream : udp->uh_stream;
    const uint64_t key = (uint64_t(tap.tcp) << 32) | stream;
    auto it = tap.rows.find(key);
    if (it == tap.rows.end()) {
        const address *src = tap.tcp ? &tcp->ip_src : &udp->ip_src;
        const address *dst = tap.tcp ? &tcp->ip_dst : &udp->ip_dst;
        auto endpoint = [pinfo](const address *addr, unsigned port) {
            const QString host = address_to_str(pinfo->pool, addr);
            return (addr->type == AT_IPv6 ? QStringLiteral("[%1]:%2") : QStringLiteral("%1:%2")).arg(host).arg(port);
        };
        const auto name = QStringLiteral("%1 %2 · %3 ↔ %4")
                .arg(tap.tcp ? QStringLiteral("TCP") : QStringLiteral("UDP")).arg(stream)
                .arg(endpoint(src, tap.tcp ? tcp->th_sport : udp->uh_sport),
                     endpoint(dst, tap.tcp ? tcp->th_dport : udp->uh_dport));
        it = tap.rows.insert(key, {name, stream, tap.tcp});
    }
    if (it->last_frame != pinfo->num) {
        it->last_frame = pinfo->num;
        const double time = nstime_to_sec(&pinfo->rel_ts);
        const auto count = [&](TimeRange range, TrafficCounts &counts) {
            if (time < range.first || time >= range.second) return;
            ++counts.packets;
            counts.bytes += pinfo->fd->pkt_len;
            if (tap.tcp && (tcp->th_analysis_flags & (TCP_A_RETRANSMISSION | TCP_A_FAST_RETRANSMISSION | TCP_A_SPURIOUS_RETRANSMISSION)))
                ++counts.retransmissions;
        };
        count(tap.current, it->b);
        if (tap.baseline) count(*tap.baseline, it->a);
    }
    return TAP_PACKET_DONT_REDRAW;
}

QString readConversations(capture_file *cf, const QString &filter, TimeRange current, std::optional<TimeRange> baseline,
                          QHash<uint64_t, Contribution> &rows)
{
    ConversationTap tcp{rows, current, baseline, true}, udp{rows, current, baseline, false};
    const QByteArray expression = filter.toUtf8();
    auto *error = register_tap_listener("tcp", &tcp, expression.constData(), 0, nullptr, countConversation, nullptr, nullptr);
    if (!error) {
        error = register_tap_listener("udp", &udp, expression.constData(), 0, nullptr, countConversation, nullptr, nullptr);
        if (!error) {
            const auto status = cf_retap_packets(cf);
            remove_tap_listener(&udp);
            remove_tap_listener(&tcp);
            return status == CF_READ_OK ? QString() : IOGraphDialog::tr("Scan interrupted. Reopen the interval to retry.");
        }
        remove_tap_listener(&tcp);
    }
    const QString message = QString::fromUtf8(error->str);
    g_string_free(error, true);
    return message;
}

QTableWidget *table(QWidget *parent, const QStringList &labels)
{
    auto *view = new QTableWidget(0, static_cast<int>(labels.size()), parent);
    view->setHorizontalHeaderLabels(labels);
    view->setEditTriggers(QAbstractItemView::NoEditTriggers);
    view->setSelectionBehavior(QAbstractItemView::SelectRows);
    view->setSelectionMode(QAbstractItemView::SingleSelection);
    view->verticalHeader()->hide();
    view->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    return view;
}

void appendRow(QTableWidget *table, const QStringList &cells)
{
    const int row = table->rowCount();
    table->insertRow(row);
    for (int col = 0; col < cells.size(); ++col)
        table->setItem(row, col, new QTableWidgetItem(cells[col]));
}

QString number(double value) { return QString::number(value, 'g', 6); }

struct IntervalStats {
    uint64_t packets = 0, bytes = 0;
    std::optional<double> peak;
};

// Read displayed values so the comparison uses the same factor and smoothing as the graph.
template<typename Container, typename Func>
void visitPoints(const Container &data, double start, double end, Func visit)
{
    for (auto it = data->findBegin(start, false); it != data->constEnd() && it->key < end; ++it)
        if (std::isfinite(it->value)) visit(it->key - start, it->value);
}

template<typename Func>
void visitGraph(IOGraph *graph, Bins bins, double width, Func visit)
{
    const auto origin = graph->startTime();
    const double offset = nstime_to_sec(&origin);
    const double start = bins.first * width + offset, end = bins.second * width + offset;
    if (graph->graph()) visitPoints(graph->graph()->data(), start, end, visit);
    else if (graph->bars()) visitPoints(graph->bars()->data(), start, end, visit);
}

IntervalStats stats(IOGraph *graph, Bins bins, double width)
{
    IntervalStats totals;
    for (int i = bins.first; i < bins.second && i <= graph->maxInterval(); ++i) {
        totals.packets += graph->binPackets(i);
        totals.bytes += graph->binBytes(i);
    }
    visitGraph(graph, bins, width, [&](double, double v) {
        if (!totals.peak || v > *totals.peak) totals.peak = v;
    });
    return totals;
}
}

void IOGraphDialog::inspectRange(const QCPRange &axis_range)
{
    QPointer<IOGraph> active = currentActiveGraph();
    if (!active || !active->configError().isEmpty() || file_closed_ || !cap_file_.isValid()) {
        ui->hintLabel->setText(tr("Enable a valid graph before selecting a range."));
        return;
    }
    const int micros = ui->intervalComboBox->currentData().toInt();
    if (micros <= 0) return;
    const double width = micros / SCALE_F;
    // Clamp before converting to integer: plot axes can be zoomed arbitrarily far.
    int limit = 0;
    double offset = 0;
    for (auto *graph : std::as_const(ioGraphs_)) {
        if (graph->visible() && graph->maxInterval() >= 0) {
            limit = std::max(limit, graph->maxInterval() + 1);
            const auto origin = graph->startTime();
            offset = nstime_to_sec(&origin);
        }
    }
    auto bound = [&](double x) { return std::clamp((x - offset) / width, 0., double(limit)); };
    const Bins selected{int(std::floor(bound(axis_range.lower))), int(std::ceil(bound(axis_range.upper)))};
    if (selected.second <= selected.first) {
        ui->hintLabel->setText(tr("Select a time range inside the captured data."));
        return;
    }
    auto timeFilter = [width](Bins bins) {
        return QStringLiteral("frame.time_relative >= %1 && frame.time_relative < %2")
                .arg(bins.first * width, 0, 'f', 6).arg(bins.second * width, 0, 'f', 6);
    };
    const QString time_filter = timeFilter(selected);
    const QString scope = active->effectiveFilter();
    const QString filter = scope.isEmpty() ? time_filter : QStringLiteral("(%1) && (%2)").arg(scope, time_filter);
    const double seconds = (selected.second - selected.first) * width;
    const auto totals = stats(active, selected, width);
    ui->dragRadioButton->setChecked(true);

    if (range_dialog_) range_dialog_->close();
    auto *dialog = new QDialog(this);
    dialog->setAttribute(Qt::WA_MacSmallSize);
    range_dialog_ = dialog;
    dialog->setObjectName("ioRangeDialog");
    dialog->setWindowTitle(tr("I/O range analysis"));
    connect(this, &IOGraphDialog::intervalChanged, dialog, &QDialog::reject);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->resize(800, 480);
    auto *layout = new QVBoxLayout(dialog);
    layout->setContentsMargins(8, 6, 8, 6);
    layout->setSpacing(4);
    auto *summary = new QLabel(tr("%1 · %2 to %3 s · duration %4 s · %5 packets · %6 bytes")
            .arg(active->name(), number(selected.first * width), number(selected.second * width),
                 number(seconds)).arg(totals.packets).arg(totals.bytes), dialog);
    summary->setTextFormat(Qt::PlainText);
    summary->setWordWrap(true);
    summary->setObjectName("rangeSummary");
    layout->addWidget(summary);
    const auto baseline = baseline_bins_;
    if (baseline) {
        auto *reference = new QLabel(tr("Comparing baseline A (%1–%2 s) with B (%3–%4 s)")
                .arg(number(baseline->first * width), number(baseline->second * width),
                     number(selected.first * width), number(selected.second * width)), dialog);
        reference->setWordWrap(true);
        layout->addWidget(reference);
    }
    auto *tabs = new QTabWidget(dialog);
    layout->addWidget(tabs);
    auto *statistics = table(tabs, baseline ? QStringList{tr("Curve"), tr("A packets/s"), tr("B packets/s"),
            tr("Rate change"), tr("A peak"), tr("B peak"), tr("Peak change"), tr("Units")} :
            QStringList{tr("Curve"), tr("Packets"), tr("Bytes"), tr("Packets/s"), tr("Peak"), tr("Units")});
    tabs->addTab(statistics, tr("Statistics"));
    auto change = [](double a, double b) { return a == 0 ? QStringLiteral("—") :
            QStringLiteral("%1%").arg(number(100. * (b - a) / std::abs(a))); };
    QVector<QPointer<IOGraph>> enabled;
    for (auto *graph : std::as_const(ioGraphs_)) {
        if (!graph->visible() || !graph->configError().isEmpty()) continue;
        enabled.append(graph);
        auto peak = [graph](const IntervalStats &s) { return s.peak ? graph->formatValue(*s.peak) : QStringLiteral("—"); };
        const auto b = stats(graph, selected, width);
        const double rate = b.packets / seconds;
        const QString units = graph->valueUnitLabel().replace(QStringLiteral("Y Field"), graph->valueUnitField());
        if (baseline) {
            const auto a = stats(graph, *baseline, width);
            const double previous = a.packets / ((baseline->second - baseline->first) * width);
            appendRow(statistics, {graph->name(), number(previous), number(rate), change(previous, rate),
                      peak(a), peak(b), a.peak && b.peak ? change(*a.peak, *b.peak) : QStringLiteral("—"), units});
        } else {
            appendRow(statistics, {graph->name(), QString::number(b.packets), QString::number(b.bytes), number(rate), peak(b), units});
        }
    }
    if (baseline) {
        auto *page = new QWidget(tabs);
        auto *box = new QVBoxLayout(page);
        box->setContentsMargins(6, 4, 6, 4);
        box->setSpacing(4);
        auto *curves = new QComboBox(page);
        curves->setAccessibleName(tr("Comparison curve"));
        for (const auto &graph : std::as_const(enabled)) curves->addItem(graph->name());
        auto *plot = new QCustomPlot(page);
        plot->setAccessibleName(tr("Aligned time ranges"));
        plot->xAxis->setLabel(tr("Seconds from range start"));
        box->addWidget(curves, 0, Qt::AlignLeading);
        box->addWidget(plot, 1);
        auto draw = [=](int index) {
            plot->clearGraphs();
            auto graph = enabled.value(index);
            if (!graph) return;
            auto series = [&](Bins bins, const QString &name, Qt::PenStyle style, QColor color) {
                auto *line = plot->addGraph();
                line->setName(name);
                line->setPen(QPen(color, 1.5, style));
                line->setScatterStyle(QCPScatterStyle(QCPScatterStyle::ssDisc, 3));
                visitGraph(graph, bins, width, [&](double x, double y) { line->addData(x, y); });
            };
            series(*baseline, tr("A · %1–%2 s").arg(number(baseline->first * width), number(baseline->second * width)),
                   Qt::DashLine, plot->palette().color(QPalette::Text));
            series(selected, tr("B · %1–%2 s").arg(number(selected.first * width), number(selected.second * width)),
                   Qt::SolidLine, graph->color());
            if (graph->formatUnits() == FORMAT_SIZE_UNIT_SECONDS)
                plot->yAxis->setTicker(QSharedPointer<QCPAxisTickerSi>::create(FORMAT_SIZE_UNIT_SECONDS));
            else
                plot->yAxis->setTicker(QSharedPointer<QCPAxisTicker>::create());
            plot->yAxis->setLabel(graph->valueUnitLabel().replace(QStringLiteral("Y Field"), graph->valueUnitField()));
            plot->legend->setVisible(true);
            plot->rescaleAxes();
            plot->xAxis->setRange(0, std::max(seconds, (baseline->second - baseline->first) * width));
            plot->replot();
        };
        PlotTheme::track(plot);
        connect(curves, &QComboBox::currentIndexChanged, page, draw);
        curves->setCurrentIndex(static_cast<int>(enabled.indexOf(active)));
        draw(curves->currentIndex());
        tabs->addTab(page, tr("Aligned curves"));
    }

    auto *page = new QWidget(tabs);
    auto *box = new QVBoxLayout(page);
    box->setContentsMargins(6, 4, 6, 4);
    box->setSpacing(4);
    auto *rank = new QComboBox(page);
    rank->setObjectName("conversationSort");
    rank->setAccessibleName(tr("Rank conversations by"));
    rank->addItems({tr("Most bytes"), tr("Most packets")});
    const bool sequence_analysis = prefs_get_bool_value(
            prefs_find_preference(prefs_find_module("tcp"), "analyze_sequence_numbers"), pref_current);
    if (sequence_analysis) rank->addItem(tr("Most retransmissions"));
    const int delta_sort = baseline ? rank->count() : -1;
    if (baseline) rank->addItem(tr("Largest rate increase (B − A)"));
    auto *search = new QLineEdit(page);
    search->setObjectName("conversationSearch");
    search->setClearButtonEnabled(true);
    search->setPlaceholderText(tr("Find IP, port or stream…"));
    search->setAccessibleName(search->placeholderText());
    search->hide();
    auto *heading = new QHBoxLayout;
    auto *status = new QLabel(page);
    status->setWordWrap(true);
    heading->addWidget(rank);
    heading->addWidget(search);
    heading->addWidget(status, 1);
    box->addLayout(heading);
    auto *ranking = table(page, {tr("TCP / UDP conversation"), tr("Bytes"), tr("Packets"), tr("Retransmissions")});
    ranking->setObjectName("conversationRanking");
    ranking->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    box->addWidget(ranking, 1);
    auto *find = new QAction(tr("Find conversation…"), ranking);
    find->setShortcut(QKeySequence::Find);
    find->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    page->addAction(find);
    ranking->addAction(find);
    ranking->setContextMenuPolicy(Qt::ActionsContextMenu);
    connect(find, &QAction::triggered, search, [search]() { search->show(); search->setFocus(); search->selectAll(); });
    connect(status, &QLabel::linkActivated, find, [find] { find->trigger(); });
    auto *cancel_search = new QShortcut(Qt::Key_Escape, search);
    cancel_search->setContext(Qt::WidgetShortcut);
    connect(cancel_search, &QShortcut::activated, search, [=]() { search->clear(); search->hide(); ranking->setFocus(); });
    ranking->setToolTip(tr("Find by IP, port or stream (%1)").arg(find->shortcut().toString(QKeySequence::NativeText)));
    auto *row = new QHBoxLayout;
    auto applyFilter = [this, dialog](const QString &expression) {
        if (file_closed_ || !cap_file_.isValid()) return;
        auto *window = mainApp->mainWindow();
        previous_range_filter_ = QString::fromUtf8(cap_file_.capFile()->dfilter);
        applied_range_filter_ = expression;
        window->setDisplayFilter(expression, FilterAction::ActionApply, FilterAction::ActionTypePlain);
        undo_range_filter_->show();
        dialog->accept();
    };
    auto streamFilter = [](QTableWidgetItem *item) {
        return QStringLiteral("%1.stream == %2")
                .arg(item->data(Qt::UserRole + 1).toBool() ? QStringLiteral("tcp") : QStringLiteral("udp"))
                .arg(item->data(Qt::UserRole).toUInt());
    };
    auto *show_conversation = new QPushButton(tr("Show conversation packets"), page);
    show_conversation->setObjectName("showConversationPackets");
    row->addWidget(show_conversation);
    auto *overlay = new QPushButton(tr("Add curve"), page);
    auto *open = new QPushButton(tr("Open TCP graph"), page);
    row->addWidget(overlay);
    row->addWidget(open);
    row->addStretch();
    box->addLayout(row);
    const int ranking_tab = tabs->addTab(page, tr("Top conversations"));
    show_conversation->setEnabled(false);
    overlay->setEnabled(false);
    open->setEnabled(false);
    connect(tabs, &QTabWidget::currentChanged, dialog, [=](int index) {
        if (index != ranking_tab || page->property("loaded").toBool() || file_closed_) return;
        page->setProperty("loaded", true);
        QHash<uint64_t, Contribution> rows;
        status->setText(tr("Reading matching conversations…"));
        QPointer<QDialog> guard(dialog);
        QString scan_filter = filter;
        std::optional<TimeRange> range_a;
        if (baseline) {
            range_a = TimeRange{baseline->first * width, baseline->second * width};
            scan_filter = QStringLiteral("(%1) || (%2)").arg(timeFilter(*baseline), time_filter);
            if (!scope.isEmpty()) scan_filter = QStringLiteral("(%1) && (%2)").arg(scope, scan_filter);
        }
        const auto error = readConversations(cap_file_.capFile(), scan_filter,
                {selected.first * width, selected.second * width}, range_a, rows);
        if (!guard || !guard->isVisible()) return;
        if (!error.isEmpty()) {
            status->setText(error);
            page->setProperty("loaded", false);
            return;
        }
        auto sort_rows = [=, rows = std::move(rows)]() {
            const bool compare = baseline && rank->currentIndex() == delta_sort;
            const QString query = search->text().trimmed();
            auto *chosen = ranking->item(ranking->currentRow(), 0);
            const QVariant previous = chosen ? chosen->data(Qt::UserRole + 2) : QVariant();
            QList<const Contribution *> values;
            const Contribution *keep = nullptr;
            auto rateA = [&](const Contribution &v) { return v.a.bytes * 8.0 / (range_a->second - range_a->first); };
            auto rateB = [&](const Contribution &v) { return v.b.bytes * 8.0 / seconds; };
            for (auto it = rows.cbegin(); it != rows.cend(); ++it) {
                const auto &v = it.value();
                if (!compare && !v.b.packets) continue;
                const QString stream = QStringLiteral("%1.stream == %2").arg(v.tcp ? "tcp" : "udp").arg(v.stream);
                if (!query.isEmpty() && !v.endpoints.contains(query, Qt::CaseInsensitive) && !stream.contains(query, Qt::CaseInsensitive))
                    continue;
                values.append(&v);
                if (previous.isValid() && previous.toULongLong() == it.key()) keep = &v;
            }
            const auto metric = [&](const Contribution &v) -> double {
                if (compare) return rateB(v) - rateA(v);
                if (rank->currentIndex() == 0) return v.b.bytes;
                if (rank->currentIndex() == 1) return v.b.packets;
                return v.b.retransmissions;
            };
            const auto matches = values.size();
            const auto count = query.isEmpty() ? std::min<qsizetype>(25, matches) : matches;
            std::partial_sort(values.begin(), values.begin() + count, values.end(), [&](auto a, auto b) {
                const auto left = metric(*a), right = metric(*b);
                return left != right ? left > right : a->endpoints < b->endpoints;
            });
            values.resize(count);
            if (keep && !values.contains(keep)) values.append(keep);
            ranking->setRowCount(0);
            QStringList headers{tr("TCP / UDP conversation"), tr("Bytes"), tr("Packets"), tr("Retransmissions")};
            if (compare) headers = {tr("TCP / UDP conversation"), tr("A bit/s"), tr("B bit/s"), tr("Δ bit/s"), tr("Presence")};
            ranking->setColumnCount(static_cast<int>(headers.size()));
            ranking->setHorizontalHeaderLabels(headers);
            int selection = 0;
            for (const auto *v : values) {
                QStringList cells{v->endpoints, QString::number(v->b.bytes), QString::number(v->b.packets),
                            v->tcp && sequence_analysis ? QString::number(v->b.retransmissions) : QStringLiteral("—")};
                if (compare) {
                    cells = {v->endpoints};
                    cells << number(rateA(*v)) << number(rateB(*v)) << number(rateB(*v) - rateA(*v))
                          << (!v->a.packets ? tr("B only") : !v->b.packets ? tr("A only") : tr("A and B"));
                }
                appendRow(ranking, cells);
                const int row_index = ranking->rowCount() - 1;
                auto *item = ranking->item(row_index, 0);
                item->setToolTip(v->endpoints);
                item->setData(Qt::UserRole, v->stream);
                item->setData(Qt::UserRole + 1, v->tcp);
                item->setData(Qt::UserRole + 2, QVariant::fromValue((uint64_t(v->tcp) << 32) | v->stream));
                item->setData(Qt::UserRole + 3, static_cast<qulonglong>(v->b.packets));
                item->setData(Qt::UserRole + 4, static_cast<qulonglong>(v->a.packets));
                if (v == keep) selection = row_index;
            }
            if (!values.isEmpty()) ranking->setCurrentCell(selection, 0);
            const QString find_label = tr("Find (%1)").arg(find->shortcut().toString(QKeySequence::NativeText)).toHtmlEscaped();
            status->setText(tr("%1 of %2 conversations").arg(values.size()).arg(matches)
                    + QStringLiteral(" · <a href='find'>%1</a>").arg(find_label));
        };
        connect(rank, &QComboBox::currentIndexChanged, dialog, sort_rows);
        connect(search, &QLineEdit::textChanged, dialog, sort_rows);
        sort_rows();
    });
    connect(ranking, &QTableWidget::itemSelectionChanged, page, [=]() {
        auto *item = ranking->item(ranking->currentRow(), 0);
        show_conversation->setEnabled(item);
        if (item) {
            show_conversation->setText(item->data(Qt::UserRole + 3).toBool() ? tr("Show conversation packets (%1)").arg(item->data(Qt::UserRole + 3).toULongLong())
                    : tr("Show packets in A (%1)").arg(item->data(Qt::UserRole + 4).toULongLong()));
        } else {
            show_conversation->setText(tr("Show conversation packets"));
        }
        overlay->setEnabled(item);
        open->setEnabled(item && item->data(Qt::UserRole + 1).toBool());
    });
    connect(show_conversation, &QPushButton::clicked, dialog, [=]() {
        if (auto *item = ranking->item(ranking->currentRow(), 0)) {
            QString interval = filter;
            if (baseline && !item->data(Qt::UserRole + 3).toBool()) {
                interval = timeFilter(*baseline);
                if (!scope.isEmpty()) interval = QStringLiteral("(%1) && (%2)").arg(scope, interval);
            }
            applyFilter(QStringLiteral("(%1) && (%2)").arg(interval, streamFilter(item)));
        }
    });
    connect(overlay, &QPushButton::clicked, dialog, [=]() {
        auto *item = ranking->item(ranking->currentRow(), 0);
        if (!active || !item || file_closed_) return;
        const auto stream = streamFilter(item);
        const QString curve_filter = active->filter();
        addGraph(true, active->getAOT(), item->text(), curve_filter.isEmpty() ? stream : QStringLiteral("(%1) && (%2)").arg(curve_filter, stream),
                 IOGraph::psLine, active->valueUnits(), active->valueUnitField(), active->movingAveragePeriod(), active->yAxisFactor());
        dialog->accept();
    });
    connect(open, &QPushButton::clicked, dialog, [=]() {
        auto *item = ranking->item(ranking->currentRow(), 0);
        if (!item || file_closed_) return;
        const auto stream = item->data(Qt::UserRole).toUInt();
        const Bins bounds = item->data(Qt::UserRole + 3).toBool() ? selected : baseline.value_or(selected);
        emit inspectTcpStream(stream, bounds.first * width, bounds.second * width);
    });

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, dialog);
    auto *apply = buttons->addButton(tr("Show interval packets (%1)").arg(totals.packets), QDialogButtonBox::ActionRole);
    apply->setObjectName("showIntervalPackets");
    apply->setToolTip(filter);
    auto *pin = buttons->addButton(baseline ? tr("Replace baseline A") : tr("Set as baseline A"), QDialogButtonBox::ActionRole);
    connect(pin, &QPushButton::clicked, dialog, [=]() {
        baseline_bins_ = selected;
        dialog->accept();
        ui->analyzeRadio->setChecked(true);
        ui->hintLabel->setText(tr("Baseline A saved. Drag another range to compare."));
    });
    if (baseline) {
        auto *clear = buttons->addButton(tr("Clear baseline"), QDialogButtonBox::ActionRole);
        connect(clear, &QPushButton::clicked, dialog, [this, dialog]() { baseline_bins_.reset(); dialog->accept(); });
    }
    connect(apply, &QPushButton::clicked, dialog, [=]() { applyFilter(filter); });
    connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
    layout->addWidget(buttons);
    dialog->show();
}
