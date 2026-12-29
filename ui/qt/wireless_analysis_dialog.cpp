/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include "wireless_analysis_dialog.h"
#include "widgets/wireless_trend.h"
#include <QComboBox>
#include <QDialogButtonBox>
#include <QDoubleSpinBox>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSplitter>
#include <QSpinBox>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <algorithm>
#include <cmath>
#include <limits>

using namespace WirelessAnalysis;
namespace {
constexpr int PageSize = 500;
class StatisticItem : public QTreeWidgetItem {
public:
    using QTreeWidgetItem::QTreeWidgetItem;
    bool operator<(const QTreeWidgetItem &other) const override {
        int column = treeWidget()->sortColumn();
        const auto a = data(column, Qt::UserRole), b = other.data(column, Qt::UserRole);
        if (a.isValid() || b.isValid())
            return (a.isValid() ? a.toDouble() : -std::numeric_limits<double>::infinity())
                    < (b.isValid() ? b.toDouble() : -std::numeric_limits<double>::infinity());
        return QTreeWidgetItem::operator<(other);
    }
};
void setMetric(QTreeWidgetItem *item, int column, std::optional<double> value, int precision = 1)
{
    item->setText(column, value ? QString::number(*value, 'f', precision) : QStringLiteral("—"));
    if (value) item->setData(column, Qt::UserRole, *value);
    item->setTextAlignment(column, Qt::AlignRight | Qt::AlignVCenter);
}
}

WirelessAnalysisDialog::WirelessAnalysisDialog(QWidget &parent, CaptureFile &capture, View view) :
    GeometryStateDialog(&parent, Qt::Window), capture_(new WirelessCapture(capture, this)), view_(view)
{
    setAttribute(Qt::WA_DeleteOnClose);
    const bool roaming = view == View::Roaming;
    setObjectName(roaming ? "wirelessRoamingDialog" : "wirelessHealthDialog");
    setWindowTitle(tr("%1 — %2").arg(roaming ? tr("Roaming Analyzer") : tr("Wireless Health"), capture.fileTitle()));
    loadGeometry(1150, 750, roaming ? "RoamingAnalyzer" : "WirelessHealth");
    auto *layout = new QVBoxLayout(this);
    auto *tools = new QHBoxLayout;
    group_ = new QComboBox(this);
    group_->setObjectName("wirelessGroup");
    group_->addItems({tr("Access points (BSSID)"), tr("Stations (STA)"), tr("Channels")});
    if (roaming) {
        group_->hide();
        tools->addWidget(new QLabel(tr("Station:"), this));
        station_ = new QComboBox(this); station_->setObjectName("roamingStation");
        station_->addItem(tr("All stations"), QString());
        tools->addWidget(station_, 1);
        events_ = new QComboBox(this);
        events_->setObjectName("roamingEvents");
        events_->addItems({tr("Data transitions"), tr("Management and EAPOL frames"), tr("Non-zero status codes")});
        tools->addWidget(events_);
        connect(events_, &QComboBox::currentIndexChanged, this, [this] {
            const QSignalBlocker block(page_);
            page_->setValue(1);
            table_->clearSelection();
            rebuild();
        });
        connect(station_, &QComboBox::currentIndexChanged, this, &WirelessAnalysisDialog::rebuild);
    } else {
        tools->addWidget(group_);
        auto *all = new QPushButton(tr("All entities"), this);
        all->setObjectName("wirelessAllEntities"); tools->addWidget(all);
        connect(all, &QPushButton::clicked, this, [this] { selectedKey_.clear(); table_->clearSelection(); updateTrend(); });
        connect(group_, &QComboBox::currentIndexChanged, this, [this] { selectedKey_.clear(); rebuild(); });
    }
    tools->addStretch();
    refresh_ = new QPushButton(tr("Refresh"), this); tools->addWidget(refresh_);
    connect(refresh_, &QPushButton::clicked, capture_, &WirelessCapture::refresh);
    layout->addLayout(tools);
    auto *times = new QHBoxLayout;
    times->addWidget(new QLabel(tr("Time range (s):"), this));
    first_ = new QDoubleSpinBox(this); last_ = new QDoubleSpinBox(this);
    first_->setObjectName("wirelessRangeStart"); last_->setObjectName("wirelessRangeEnd");
    for (auto *spin : {first_, last_}) {
        spin->setDecimals(9); spin->setRange(-9e9, 9e9); spin->setSingleStep(0.1);
        spin->setKeyboardTracking(false); times->addWidget(spin);
        connect(spin, &QDoubleSpinBox::valueChanged, this, [this] { setRange(first_->value(), last_->value()); });
    }
    auto *reset = new QPushButton(tr("All time"), this); reset->setObjectName("wirelessAllTime");
    times->addWidget(reset); times->addStretch();
    connect(reset, &QPushButton::clicked, this, &WirelessAnalysisDialog::resetRange);
    layout->addLayout(times);
    selection_ = new QLabel(this); selection_->setTextFormat(Qt::PlainText); layout->addWidget(selection_);
    table_ = new QTreeWidget(this); table_->setObjectName("wirelessTable");
    table_->setRootIsDecorated(false);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setUniformRowHeights(true);
    if (roaming) {
        table_->setHeaderLabels({tr("Time (s)"), tr("Station"), tr("Old BSSID"), tr("New BSSID"),
                                tr("Data gap (ms)"), tr("Old packet"), tr("New packet"), tr("Clock source")});
        auto *splitter = new QSplitter(Qt::Vertical, this);
        splitter->addWidget(table_);
        auto *details = new QWidget(splitter);
        auto *detailLayout = new QVBoxLayout(details);
        detailLayout->setContentsMargins(0, 4, 0, 0);
        timing_ = new QLabel(details);
        timing_->setObjectName("roamingTiming");
        timing_->setTextFormat(Qt::PlainText);
        timing_->setWordWrap(true);
        detailLayout->addWidget(timing_);
        stages_ = new QTreeWidget(details);
        stages_->setObjectName("roamingStages");
        stages_->setRootIsDecorated(false);
        stages_->setUniformRowHeights(true);
        stages_->setAlternatingRowColors(true);
        stages_->setHeaderLabels({tr("Frame"), tr("Time (s)"), tr("Δ (ms)"), tr("Phase"), tr("Direction"),
                                  tr("BSSID"), tr("Channel"), tr("Signal (dBm)"), tr("Details")});
        detailLayout->addWidget(stages_, 1);
        splitter->addWidget(details);
        splitter->setStretchFactor(0, 2);
        splitter->setStretchFactor(1, 3);
        layout->addWidget(splitter, 1);
        connect(stages_, &QTreeWidget::itemActivated, this, [this](QTreeWidgetItem *item) {
            if (capture_->sourceValid()) emit goToPacket(item->data(0, Qt::UserRole).toUInt());
        });
        auto *navigation = new QHBoxLayout;
        oldPacket_ = new QPushButton(tr("Go to old packet"), this); oldPacket_->setObjectName("roamingOldPacket");
        newPacket_ = new QPushButton(tr("Go to new packet"), this); newPacket_->setObjectName("roamingNewPacket");
        health_ = new QPushButton(tr("Station health…"), this); health_->setObjectName("roamingHealth");
        navigation->addWidget(oldPacket_); navigation->addWidget(newPacket_); navigation->addWidget(health_); navigation->addStretch();
        layout->addLayout(navigation);
        connect(table_, &QTreeWidget::itemSelectionChanged, this, [this] {
            updateNavigation();
            updateJourney();
        });
        auto jump = [this](bool old) {
            if (!capture_->sourceValid() || table_->selectedItems().isEmpty()) return;
            auto *item = table_->selectedItems().first();
            emit goToPacket(item->data(old ? 5 : 6, Qt::UserRole).toUInt());
        };
        connect(oldPacket_, &QPushButton::clicked, this, [jump] { jump(true); });
        connect(newPacket_, &QPushButton::clicked, this, [jump] { jump(false); });
        connect(table_, &QTreeWidget::itemDoubleClicked, this, [jump] { jump(false); });
        connect(health_, &QPushButton::clicked, this, [this] {
            if (table_->selectedItems().isEmpty()) return;
            const auto &event = roams_[table_->selectedItems().first()->data(0, Qt::UserRole + 1).toInt()];
            emit showStationHealth(event.sta, {event.oldTimeNs, event.newTimeNs});
        });
    } else {
        table_->setHeaderLabels({tr("Entity"), tr("Packets"), tr("Retries"), tr("Retry (%)"), tr("Signal (dBm)"), tr("PHY rate (Mb/s)")});
        auto *splitter = new QSplitter(Qt::Vertical, this);
        trend_ = new WirelessTrend(this); trend_->setObjectName("wirelessTrend");
        splitter->addWidget(trend_); splitter->addWidget(table_); splitter->setStretchFactor(0, 3); splitter->setStretchFactor(1, 2);
        layout->addWidget(splitter, 1);
        connect(trend_, &WirelessTrend::rangeSelected, this, &WirelessAnalysisDialog::setRange);
        connect(trend_, &WirelessTrend::resetRequested, this, &WirelessAnalysisDialog::resetRange);
        connect(table_, &QTreeWidget::itemSelectionChanged, this, [this] {
            if (!table_->selectedItems().isEmpty()) selectedKey_ = table_->selectedItems().first()->text(0);
            updateTrend();
        });
    }
    auto *pages = new QHBoxLayout;
    pages->addWidget(new QLabel(tr("Page:"), this));
    page_ = new QSpinBox(this); page_->setObjectName("wirelessPage"); page_->setMinimum(1);
    pageCount_ = new QLabel(this); pages->addWidget(page_); pages->addWidget(pageCount_); pages->addStretch();
    layout->addLayout(pages);
    connect(page_, &QSpinBox::valueChanged, this, &WirelessAnalysisDialog::rebuild);
    table_->setSortingEnabled(true);
    table_->sortByColumn(0, Qt::AscendingOrder);
    connect(table_->header(), &QHeaderView::sortIndicatorChanged, this, [this] {
        const QSignalBlocker block(page_);
        page_->setValue(1);
        rebuild();
    });
    auto *note = new QLabel(roaming
        ? tr("Observed BSSID changes between non-retry data frames. Data gap is not measured application downtime. Cross-interface timestamps require aligned capture clocks.")
        : tr("Signal is measured at the capture location. PHY rate is not throughput. Retry percentage uses captured management/data frames. Drag the chart to focus all three trends; double-click for all time."), this);
    note->setWordWrap(true); layout->addWidget(note);
    status_ = new QLabel(this); status_->setObjectName("wirelessStatus"); status_->setTextFormat(Qt::PlainText); status_->setWordWrap(true);
    layout->addWidget(status_);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this); layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::close);
    redraw_.setSingleShot(true); redraw_.setInterval(200);
    connect(&redraw_, &QTimer::timeout, this, &WirelessAnalysisDialog::rebuild);
    connect(capture_, &WirelessCapture::updated, this, [this] {
        if (!redraw_.isActive()) redraw_.start();
        updateNavigation();
    });
    rebuild();
}
Group WirelessAnalysisDialog::group() const { return static_cast<Group>(group_->currentIndex()); }
Range WirelessAnalysisDialog::range() const
{
    return {static_cast<qint64>(std::round(first_->value() * 1e9)), static_cast<qint64>(std::round(last_->value() * 1e9))};
}
void WirelessAnalysisDialog::setRange(double first, double last)
{
    const auto extent = capture_->model().extent();
    const double low = extent.first / 1e9, high = extent.last / 1e9;
    if (first > last) std::swap(first, last);
    QSignalBlocker a(first_), b(last_);
    first_->setValue(std::clamp(first, low, high)); last_->setValue(std::clamp(last, low, high));
    allTime_ = false; rebuild();
}
void WirelessAnalysisDialog::resetRange() { allTime_ = true; rebuild(); }
void WirelessAnalysisDialog::selectStation(Mac sta, Range selected)
{
    group_->setCurrentIndex(1); selectedKey_ = macString(sta);
    // The new window may still be collecting data. Preserve the requested range.
    allTime_ = false;
    const QSignalBlocker firstBlock(first_), lastBlock(last_);
    first_->setValue(selected.first / 1e9); last_->setValue(selected.last / 1e9);
    rebuild();
}
void WirelessAnalysisDialog::updateNavigation()
{
    const bool valid = capture_->sourceValid();
    refresh_->setEnabled(valid);
    if (!oldPacket_) return;
    const bool selected = valid && !table_->selectedItems().isEmpty();
    const bool prior = selected && table_->selectedItems().first()->data(5, Qt::UserRole).toUInt();
    oldPacket_->setEnabled(prior); newPacket_->setEnabled(selected); health_->setEnabled(prior);
}
void WirelessAnalysisDialog::rebuild()
{
    const auto &model = capture_->model();
    if (allTime_) {
        const auto extent = model.extent();
        QSignalBlocker a(first_), b(last_);
        first_->setValue(extent.first / 1e9); last_->setValue(extent.last / 1e9);
    }
    const QSignalBlocker block(table_);
    const QSignalBlocker headerBlock(table_->header());
    const int sortColumn = table_->header()->sortIndicatorSection();
    const bool descending = table_->header()->sortIndicatorOrder() == Qt::DescendingOrder;
    quint32 selectedFrame = table_->selectedItems().isEmpty() ? 0 : table_->selectedItems().first()->data(6, Qt::UserRole).toUInt();
    table_->setSortingEnabled(false); table_->clear();
    if (view_ == View::Roaming) {
        const bool management = events_->currentIndex() != 0;
        roams_ = model.roaming(management, events_->currentIndex() == 2);
        auto *header = table_->headerItem();
        header->setText(2, management ? tr("Prior data BSSID") : tr("Old BSSID"));
        header->setText(3, management ? tr("BSSID / target") : tr("New BSSID"));
        header->setText(4, management ? tr("Phase") : tr("Data gap (ms)"));
        header->setText(6, management ? tr("Event frame") : tr("New packet"));
        header->setText(7, management ? tr("Status code") : tr("Clock source"));
        newPacket_->setText(management ? tr("Go to event") : tr("Go to new packet"));
        const QSignalBlocker stationBlock(station_);
        QString selected = station_->currentData().toString();
        station_->clear(); station_->addItem(tr("All stations"), QString());
        const auto stations = model.health(Group::Station, model.extent());
        for (auto it = stations.cbegin(); it != stations.cend(); ++it) station_->addItem(it.key(), it.key());
        // Keep a selection that has not been reached by a partial rescan yet.
        if (!selected.isEmpty() && station_->findData(selected) < 0) station_->addItem(selected, selected);
        station_->setCurrentIndex(std::max(0, station_->findData(selected)));
        QVector<int> matches;
        for (qsizetype i = 0; i < roams_.size(); ++i) {
            const auto &event = roams_[i];
            if (!range().contains(event.newTimeNs) || (!selected.isEmpty() && macString(event.sta) != selected)) continue;
            matches.append(static_cast<int>(i));
        }
        const auto sortValue = [sortColumn, management](const Roam &event) -> qint64 {
            switch (sortColumn) {
            case 1: return event.sta;
            case 2: return event.oldBssid;
            case 3: return event.newBssid;
            case 4: return management ? static_cast<qint64>(event.phase) : event.gapNs();
            case 5: return event.oldFrame;
            case 6: return event.newFrame;
            case 7: return management ? event.status : event.crossInterface;
            default: return event.newTimeNs;
            }
        };
        std::stable_sort(matches.begin(), matches.end(), [&](int a, int b) {
            return descending ? sortValue(roams_[a]) > sortValue(roams_[b]) : sortValue(roams_[a]) < sortValue(roams_[b]);
        });
        const QSignalBlocker pageBlock(page_);
        page_->setMaximum(std::max(1, static_cast<int>((matches.size() + PageSize - 1) / PageSize)));
        pageCount_->setText(tr("of %1 · %2 rows · up to %3 per page").arg(page_->maximum()).arg(matches.size()).arg(PageSize));
        const int start = (page_->value() - 1) * PageSize;
        for (int row = start; row < std::min(start + PageSize, static_cast<int>(matches.size())); ++row) {
            const int i = matches[row];
            const auto &event = roams_[i];
            auto *item = new StatisticItem(table_);
            setMetric(item, 0, event.newTimeNs / 1e9, 6);
            item->setData(0, Qt::UserRole + 1, static_cast<int>(i));
            item->setText(1, macString(event.sta));
            item->setText(2, event.oldBssid ? macString(event.oldBssid) : QStringLiteral("—"));
            item->setText(3, macString(event.newBssid));
            if (event.oldFrame) setMetric(item, 5, event.oldFrame, 0);
            else item->setText(5, QStringLiteral("—"));
            setMetric(item, 6, event.newFrame, 0);
            if (management) {
                item->setText(4, phaseName(event.phase));
                item->setData(4, Qt::UserRole, static_cast<int>(event.phase));
                if (event.status >= 0) setMetric(item, 7, event.status, 0);
                else item->setText(7, QStringLiteral("—"));
            } else {
                setMetric(item, 4, event.gapNs() / 1e6, 3);
                item->setText(7, event.crossInterface ? tr("Multiple interfaces") : tr("Same interface"));
                item->setData(7, Qt::UserRole, event.crossInterface);
            }
            if (event.newFrame == selectedFrame) item->setSelected(true);
        }
        if (table_->selectedItems().isEmpty() && table_->topLevelItemCount())
            table_->setCurrentItem(table_->topLevelItem(0));
        selection_->setText((management ? tr("%1 frames in range · %2 stations in capture")
                                        : tr("%1 transitions in range · %2 stations in capture"))
                            .arg(matches.size()).arg(stations.size()));
        updateJourney();
    } else {
        const auto stats = model.health(group(), range());
        QVector<QMap<QString, Stats>::const_iterator> rows;
        for (auto it = stats.cbegin(); it != stats.cend(); ++it) rows.append(it);
        const auto sortValue = [sortColumn](const Stats &s) -> double {
            switch (sortColumn) {
            case 1: return s.packets;
            case 2: return s.retries;
            case 3: return s.retryPercent().value_or(-std::numeric_limits<double>::infinity());
            case 4: return s.signal().value_or(-std::numeric_limits<double>::infinity());
            default: return s.rate().value_or(-std::numeric_limits<double>::infinity());
            }
        };
        std::stable_sort(rows.begin(), rows.end(), [&](auto a, auto b) {
            if (sortColumn == 0) return descending ? a.key() > b.key() : a.key() < b.key();
            return descending ? sortValue(a.value()) > sortValue(b.value()) : sortValue(a.value()) < sortValue(b.value());
        });
        const QSignalBlocker pageBlock(page_);
        page_->setMaximum(std::max(1, static_cast<int>((stats.size() + PageSize - 1) / PageSize)));
        pageCount_->setText(tr("of %1 · %2 rows · up to %3 per page").arg(page_->maximum()).arg(stats.size()).arg(PageSize));
        const int start = (page_->value() - 1) * PageSize;
        for (int row = start; row < std::min(start + PageSize, static_cast<int>(rows.size())); ++row) {
            const auto it = rows[row];
            auto *item = new StatisticItem(table_); item->setText(0, it.key());
            const auto &s = it.value();
            setMetric(item, 1, s.packets, 0); setMetric(item, 2, s.retries, 0);
            setMetric(item, 3, s.retryPercent()); setMetric(item, 4, s.signal()); setMetric(item, 5, s.rate());
            item->setToolTip(4, tr("%1 signal measurements").arg(s.signalCount));
            item->setToolTip(5, tr("%1 PHY rate measurements").arg(s.rateCount));
            if (it.key() == selectedKey_) item->setSelected(true);
        }
        updateTrend();
    }
    table_->setSortingEnabled(true);
    for (int col = 0; col < table_->columnCount(); ++col) table_->resizeColumnToContents(col);
    QString status = tr("%1 WLAN frames · %2 / %3 capture packets scanned · independent of the main display filter")
            .arg(model.samples().size()).arg(capture_->scanned()).arg(capture_->total());
    if (!capture_->sourceValid()) status += tr(" · Capture closed or reloaded; snapshot retained, navigation disabled");
    if (model.limited()) status += tr(" · Sample limit reached; results are incomplete");
    if (!capture_->error().isEmpty()) status += QStringLiteral(" · ") + capture_->error();
    status_->setText(status); updateNavigation();
}
void WirelessAnalysisDialog::updateTrend()
{
    if (!trend_) return;
    selection_->setText(selectedKey_.isEmpty() ? tr("All entities in selected group") : tr("Selected: %1").arg(selectedKey_));
    trend_->setData(capture_->model().trend(group(), selectedKey_, range(), 120), range());
}

QString WirelessAnalysisDialog::phaseName(Phase phase) const
{
    switch (phase) {
    case Phase::LastData: return tr("Last data on prior AP");
    case Phase::FirstData: return tr("First data on new AP");
    case Phase::ProbeRequest: return tr("Probe request");
    case Phase::ProbeResponse: return tr("Probe response");
    case Phase::NeighborRequest: return tr("11k neighbor request");
    case Phase::NeighborResponse: return tr("11k neighbor report");
    case Phase::BtmQuery: return tr("11v BTM query");
    case Phase::BtmRequest: return tr("11v BTM request");
    case Phase::BtmResponse: return tr("11v BTM response");
    case Phase::FtRequest: return tr("11r FT over DS request");
    case Phase::FtResponse: return tr("11r FT over DS response");
    case Phase::Authentication: return tr("Authentication");
    case Phase::AssocRequest: return tr("Association request");
    case Phase::AssocResponse: return tr("Association response");
    case Phase::ReassocRequest: return tr("Reassociation request");
    case Phase::ReassocResponse: return tr("Reassociation response");
    case Phase::Disassoc: return tr("Disassociation");
    case Phase::Deauth: return tr("Deauthentication");
    case Phase::Eapol: return QStringLiteral("EAPOL");
    case Phase::Retry: return tr("Data retry");
    default: return {};
    }
}

void WirelessAnalysisDialog::updateJourney()
{
    const QSignalBlocker block(stages_);
    stages_->clear();
    if (table_->selectedItems().isEmpty()) {
        timing_->setText(tr("Select a transition or a management frame to inspect the exchange."));
        return;
    }
    const auto &event = roams_.at(table_->selectedItems().first()->data(0, Qt::UserRole + 1).toInt());
    const auto journey = capture_->model().journey(event);
    auto ms = [](std::optional<qint64> ns) {
        return ns ? QString::number(double(*ns) / 1e6, 'f', 6) : QStringLiteral("—");
    };
    QString info;
    if (event.phase == Phase::None) {
        info = tr("Measured intervals (ms) · Authentication %1 · (Re)association %2 · Auth to association %3 · "
                  "EAPOL M1–M4 %4 · Association to data %5")
                .arg(ms(journey.authNs), ms(journey.associationNs), ms(journey.setupNs),
                     ms(journey.keyNs), ms(journey.firstDataNs));
        info += tr("\n— means incomplete evidence. Includes up to 5 s of preparation and teardown. Double-click a frame to inspect it.");
    } else {
        info = tr("Selected frame and nearby exchanges (±5 s) for this station and APs, plus prior data when available.");
    }
    if (journey.crossInterface) info += tr(" Multiple interfaces. Check clock alignment.");
    if (journey.limited) info += tr(" Timeline truncated at 1,000 frames.");
    timing_->setText(info);
    std::optional<qint64> previous;
    QTreeWidgetItem *selected = nullptr;
    for (const auto &p : journey.steps) {
        auto *row = new QTreeWidgetItem(stages_);
        setMetric(row, 0, p.frame, 0);
        setMetric(row, 1, p.timeNs / 1e9, 6);
        if (previous) setMetric(row, 2, static_cast<double>((static_cast<long double>(p.timeNs) - *previous) / 1e6), 6);
        else row->setText(2, QStringLiteral("—"));
        previous = p.timeNs;
        QString phase = phaseName(p.phase);
        if (p.phase == Phase::Authentication && p.algorithm == 2) phase = tr("11r FT authentication");
        if (p.keyMessage) phase += QStringLiteral(" M%1").arg(p.keyMessage);
        row->setText(3, phase);
        row->setText(4, p.fromAp ? QStringLiteral("AP → STA") : QStringLiteral("STA → AP"));
        row->setText(5, macString(p.bssid));
        row->setText(6, p.channel ? QString::number(p.channel) : QStringLiteral("—"));
        setMetric(row, 7, p.signalDbm, 0);
        QStringList text;
        if (p.retry) text << tr("Retry");
        if (p.status >= 0) text << tr("Status %1").arg(p.status);
        if (p.reason >= 0) text << tr("Reason %1").arg(p.reason);
        if (p.algorithm >= 0) text << tr("Algorithm %1").arg(p.algorithm);
        if (p.sequence >= 0) text << tr("Sequence %1").arg(p.sequence);
        if (p.token >= 0) text << tr("Token %1").arg(p.token);
        if (p.peer) text << (p.phase == Phase::ReassocRequest ? tr("Current AP %1") : tr("Target AP %1")).arg(macString(p.peer));
        if (journey.crossInterface) text << tr("Interface %1").arg(p.interfaceId);
        row->setText(8, text.join(QStringLiteral(" · ")));
        row->setToolTip(8, row->text(8));
        if (p.status > 0 || p.reason >= 0) {
            auto font = row->font(8);
            font.setBold(true);
            row->setFont(8, font);
        }
        if (p.frame == event.newFrame) selected = row;
    }
    for (int col = 0; col < stages_->columnCount(); ++col) stages_->resizeColumnToContents(col);
    if (selected) stages_->setCurrentItem(selected);
}
