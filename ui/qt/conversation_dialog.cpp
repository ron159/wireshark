/* conversation_dialog.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "conversation_dialog.h"

#include <epan/prefs.h>
#include <epan/to_str.h>
#include <epan/dissectors/packet-tcp.h>

#include "ui/recent.h"
#include "ui/tap-tcp-stream.h"

#include "wsutil/str_util.h"

#include <ui/qt/main_window.h>
#include <ui/qt/utils/qt_ui_utils.h>
#include <ui/qt/models/timeline_delegate.h>
#include <ui/qt/models/atap_data_model.h>
#include <ui/qt/widgets/traffic_tab.h>
#include <ui/qt/widgets/traffic_types_list.h>
#include "main_application.h"

#include <QAbstractProxyModel>
#include <QAction>
#include <QComboBox>
#include <QLabel>
#include <QVBoxLayout>
#include <QTreeView>
#include <epan/prefs-int.h>
#include <QCheckBox>
#include <QDateTime>
#include <QDialogButtonBox>
#include <QPushButton>
#include <QString>

// To do:
// - https://gitlab.com/wireshark/wireshark/-/issues/6727
//   - Wide last column?
// - Improper wildcard handling https://gitlab.com/wireshark/wireshark/-/issues/8010
// - TShark consolidation https://gitlab.com/wireshark/wireshark/-/issues/6310
// - Display filter entry?
// - Add follow, copy & graph actions to context menu.

// Bugs:
// - Slow for large numbers of items.
// - Name resolution doesn't do anything if its preference is disabled.

// Fixed bugs:
// - Friendly unit displays https://gitlab.com/wireshark/wireshark/-/issues/9231
// - Misleading bps calculation https://gitlab.com/wireshark/wireshark/-/issues/8703
// - Show Absolute time in conversation tables https://gitlab.com/wireshark/wireshark/-/issues/11618
// - The value of 'Rel start' and 'Duration' in "Conversations" no need too precise https://gitlab.com/wireshark/wireshark/-/issues/12803


static const QString table_name_ = QObject::tr("Conversation");

static ATapDataModel * createModel(int protoId, QString filter)
{
    return new ConversationDataModel(protoId, filter);
}

ConversationDialog::ConversationDialog(QWidget &parent, CaptureFile &cf) :
    TrafficTableDialog(parent, cf, table_name_)
{
    trafficList()->setProtocolInfo(table_name_, &(recent.conversation_tabs));
    trafficTab()->setProtocolInfo(table_name_, trafficList(), &(recent.conversation_tabs), &(recent.conversation_tabs_columns), &createModel);
    evidence_panel_ = new QWidget(this);
    auto *details = new QHBoxLayout(evidence_panel_);
    details->setContentsMargins(0, 0, 0, 0);
    evidence_text_ = new QLabel(evidence_panel_);
    evidence_text_->setObjectName("tcpEvidenceSummary");
    evidence_text_->setWordWrap(true);
    evidence_text_->setTextInteractionFlags(Qt::LinksAccessibleByMouse | Qt::LinksAccessibleByKeyboard);
    evidence_frames_ = new QComboBox(evidence_panel_);
    evidence_frames_->setAccessibleName(tr("Evidence frames"));
    evidence_frames_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    evidence_frames_->setMinimumContentsLength(14);
    details->addWidget(evidence_text_, 1);
    details->addWidget(evidence_frames_);
    auto *layout = qobject_cast<QVBoxLayout *>(this->layout());
    layout->insertWidget(layout->count() - 1, evidence_panel_);
    evidence_panel_->hide();
    connect(evidence_text_, &QLabel::linkActivated, this, [this](const QString &link) {
        if (!file_closed_) emit goToEvidenceFrame(link.toUInt());
    });
    connect(evidence_frames_, &QComboBox::activated, this, [this](int i) {
        if (!file_closed_) emit goToEvidenceFrame(evidence_frames_->itemData(i).toUInt());
    });
    evidence_action_ = new QAction(tr("TCP evidence"), this);
    evidence_action_->setShortcut(Qt::Key_Space);
    evidence_action_->setShortcutContext(Qt::WidgetShortcut);
    connect(evidence_action_, &QAction::triggered, this, &ConversationDialog::toggleEvidence);
    trafficTab()->setDelegate([this](QWidget *view) {
        auto *delegate = new TimelineDelegate(view);
        delegate->setDataRole(ATapDataModel::TIMELINE_DATA);
        view->addAction(evidence_action_);
        connect(delegate, &TimelineDelegate::rangeSelected, this, [this](const QModelIndex &index, double start, double end) {
            if (file_closed_) return;
            auto *proxy = qobject_cast<const QAbstractProxyModel *>(index.model());
            auto *model = proxy ? qobject_cast<ConversationDataModel *>(proxy->sourceModel()) : nullptr;
            if (!model) return;
            QString filter = model->rowFilter(proxy->mapToSource(index).row());
            if (filter.isEmpty()) return;
            if (displayFilterCheckBox()->isChecked() && !cap_file_.displayFilter().isEmpty())
                filter = QStringLiteral("(%1) && (%2)").arg(cap_file_.displayFilter(), filter);
            emit graphTimeRange(filter, start, end);
        });
        return delegate;
    });

    connect(trafficTab(), &TrafficTab::filterAction, this, &ConversationDialog::filterAction);
    connect(trafficTab()->tabBar(), &QTabBar::currentChanged, this, &ConversationDialog::tabChanged);
    connect(trafficTab(), &TrafficTab::tabDataChanged, this, &ConversationDialog::tabChanged);

    follow_bt_ = buttonBox()->addButton(tr("Follow Stream…"), QDialogButtonBox::ActionRole);
    follow_bt_->setToolTip(tr("Follow a TCP or UDP stream."));
    connect(follow_bt_, &QPushButton::clicked, this, &ConversationDialog::followStream);

    graph_bt_ = buttonBox()->addButton(tr("TCP Stream Graph…"), QDialogButtonBox::ActionRole);
    graph_bt_->setToolTip(tr("Open the selected TCP stream. Press Space in the table for evidence frames."));
    connect(graph_bt_, &QPushButton::clicked, this, &ConversationDialog::graphTcp);

    iograph_bt_ = buttonBox()->addButton(tr("I/O Graphs"), QDialogButtonBox::ActionRole);
    iograph_bt_->setToolTip(tr("I/OGraph TCP conversations."));
    connect(iograph_bt_, SIGNAL(clicked()), this, SLOT(showGraphIO()));

    tabChanged(trafficTab()->currentIndex());

    absoluteTimeCheckBox()->show();

    updateWidgets();
}

void ConversationDialog::captureFileClosing()
{
    trafficTab()->disableTap();
    displayFilterCheckBox()->setEnabled(false);
    follow_bt_->setEnabled(false);
    graph_bt_->setEnabled(false);
    evidence_panel_->hide();
    evidence_action_->setEnabled(false);
    TrafficTableDialog::captureFileClosing();
}

void ConversationDialog::followStream()
{
    if (file_closed_)
        return;

    // This is null if there's no items for the current tab, but there's no
    // stream to follow in that case.
    QVariant protoIdData = trafficTab()->currentItemData(ATapDataModel::PROTO_ID);
    if (protoIdData.isNull())
        return;

    int protoId = protoIdData.toInt();
    if (get_follow_by_proto_id(protoId) == nullptr)
        return;

    int convId = trafficTab()->currentItemData(ATapDataModel::CONVERSATION_ID).toInt();

    // ATapDataModel doesn't support a substream ID (XXX: yet), so set it to a
    // dummy value.
    emit openFollowStreamDialog(protoId, convId, 0);
}

QModelIndex ConversationDialog::selectedTcp()
{
    auto *tree = qobject_cast<QTreeView *>(trafficTab()->currentWidget());
    if (file_closed_ || !tree || !tree->selectionModel()) return {};
    const auto rows = tree->selectionModel()->selectedRows();
    if (rows.size() != 1 || rows.first().data(ATapDataModel::PROTO_ID).toInt() != proto_get_id_by_filter_name("tcp")
            || rows.first().data(ATapDataModel::CONVERSATION_ID).toUInt() == CONV_ID_UNSET) return {};
    return rows.first();
}

void ConversationDialog::graphTcp()
{
    const auto selected = selectedTcp();
    if (selected.isValid()) emit graphTcpStream(selected.data(ATapDataModel::CONVERSATION_ID).toUInt());
}

void ConversationDialog::toggleEvidence()
{
    const auto selected = selectedTcp();
    if (evidence_panel_->isVisible() || !selected.isValid()) {
        evidence_panel_->hide();
        return;
    }
    showEvidence(selected);
}

void ConversationDialog::showEvidence(const QModelIndex &index)
{
    auto *proxy = qobject_cast<const QAbstractProxyModel *>(index.model());
    auto *model = proxy ? qobject_cast<ConversationDataModel *>(proxy->sourceModel()) : nullptr;
    if (!model) return;
    evidence_stream_ = index.data(ATapDataModel::CONVERSATION_ID).toUInt();
    const auto *evidence = model->tcpEvidence(evidence_stream_);
    QStringList summary;
    const bool analysis = prefs_get_bool_value(prefs_find_preference(prefs_find_module("tcp"), "analyze_sequence_numbers"), pref_current);
    auto link = [](unsigned frame, const QString &text) {
        return QStringLiteral("<a href='%1'>%2</a>").arg(frame).arg(text.toHtmlEscaped());
    };
    QString retrans = analysis ? tr("Retransmissions: %1").arg(evidence ? evidence->retransmissions : 0) : tr("Retransmission analysis off");
    QString resets = tr("RST: %1").arg(evidence ? evidence->resets : 0);
    bool first_retrans = true, first_reset = true;
    QString first_window;
    evidence_frames_->clear();
    if (evidence) {
        for (const auto &e : evidence->events) {
            QString description;
            if (e.kind == TcpEvidenceEvent::Retransmission) {
                description = tr("Retransmission");
                if (first_retrans) retrans = link(e.frame, retrans);
                first_retrans = false;
            } else if (e.kind == TcpEvidenceEvent::Reset) {
                description = tr("RST");
                if (first_reset) resets = link(e.frame, resets);
                first_reset = false;
            } else if (e.kind == TcpEvidenceEvent::Probe) {
                description = tr("Zero-window probe");
            } else {
                const double end = e.endFrame ? e.endTime : nstime_to_sec(&cap_file_.capFile()->elapsed_time);
                description = tr("Zero window: %1 s · probes: %2").arg(std::max(0., end - e.startTime), 0, 'g', 6).arg(e.probes);
                if (first_window.isEmpty()) {
                    first_window = link(e.frame, description) + QStringLiteral(" · ") +
                            (e.endFrame ? link(e.endFrame, (e.endedByReset ? tr("Reset in frame %1") : tr("Reopened in frame %1")).arg(e.endFrame))
                                        : tr("Open at capture end"));
                }
            }
            if (e.kind == TcpEvidenceEvent::ZeroWindow && !e.endFrame)
                description += QStringLiteral(" · ") + tr("Open at capture end");
            evidence_frames_->addItem(tr("Frame %1 · %2").arg(e.frame).arg(description), e.frame);
            if (e.endFrame)
                evidence_frames_->addItem((e.endedByReset ? tr("Reset in frame %1") : tr("Reopened in frame %1")).arg(e.endFrame), e.endFrame);
        }
    }
    summary << retrans << resets;
    if (!first_window.isEmpty()) summary << first_window;
    evidence_text_->setText(summary.join(QStringLiteral(" · ")));
    evidence_frames_->setVisible(evidence_frames_->count() > 0);
    evidence_panel_->show();
}

void ConversationDialog::showGraphIO()
{
    int endpointType = trafficTab()->currentItemData(ATapDataModel::ENDPOINT_DATATYPE).toInt();

    /* get protoId from its corresponding proto shortname
     *
     * XXX - we could directly get this value from a stored value at the
     * conversation level, but doing it here is a good compromise (lower memory
     * consumption, lesser function calls)
     */
    int protoId;
    switch(endpointType) {
        case CONVERSATION_TCP:
            protoId = proto_get_id_by_short_name("TCP");
            break;
        case CONVERSATION_UDP:
            protoId = proto_get_id_by_short_name("UDP");
            break;
        case CONVERSATION_IP:
            protoId = proto_get_id_by_short_name("IPv4");
            break;
        case CONVERSATION_IPV6:
            protoId = proto_get_id_by_short_name("IPv6");
            break;
        case CONVERSATION_ETH:
            protoId = proto_get_id_by_short_name("Ethernet");
            break;
        default:
            return;
            break;
    }

    QVector<uint> typed_conv_ids;
    QVector<QVariant> agg_conv_filters;

    /* First element of the list is the protoId, */
    typed_conv_ids.append(protoId);
    agg_conv_filters.append(protoId);

    QList<QList<QVariant>> lst_ids = trafficTab()->selectedItemsIOGData();

    /* and it is followed by all selected conversations IDs,
     * for both id based list, and aggregated list
     * If no conversation is selected, just go ahead with the
     * default dialog. */

    if(lst_ids.size()>0) {
        // id based list
        QList<QVariant> lst_vars = lst_ids.at(0);
        for (qsizetype i = 1; i < lst_vars.size(); ++i) {
            typed_conv_ids.append(lst_vars[i].toInt());
        }

        // aggregated based list
        lst_vars = lst_ids.at(1);
        for (qsizetype i = 1; i < lst_vars.size(); ++i) {
            agg_conv_filters.append(lst_vars[i]);
        }
    }

    /* Trigger the I/O Graph window opening by emitting the signal with the necessary information:
     *   whether the Filter Display is to be applied for a graph
     *   the QVector containing the TCP selected conversations IDs
     */
    emit openIOGraph(this->displayFilterCheckBox()->isChecked(), typed_conv_ids, agg_conv_filters);
}

void ConversationDialog::tabChanged(int)
{
    // By default we'll open the last known opened tab from the Profile
    GList *selected_tab = NULL;

    bool follow = false;
    const auto selected = selectedTcp();
    bool iograph = false;

    if (!file_closed_) {
        QVariant current_tab_var = trafficTab()->tabBar()->tabData(trafficTab()->currentIndex());
        if (!current_tab_var.isNull()) {
            TabData current_tab_data = qvariant_cast<TabData>(current_tab_var);
            follow = (get_follow_by_proto_id(current_tab_data.protoId()) != nullptr);

            for (GList * endTab = recent.conversation_tabs; endTab; endTab = endTab->next) {
                int protoId = proto_get_id_by_short_name((const char *)endTab->data);
                if ((protoId > -1) && (protoId==current_tab_data.protoId())) {
                    selected_tab = endTab;
                }
            }

            // Move the selected tab to the head
            if (selected_tab != nullptr) {
                recent.conversation_tabs = g_list_remove_link(recent.conversation_tabs, selected_tab);
#if GLIB_CHECK_VERSION(2, 62, 0)
                recent.conversation_tabs = g_list_insert_before_link(recent.conversation_tabs, recent.conversation_tabs, selected_tab);
#else
                recent.conversation_tabs = g_list_prepend(recent.conversation_tabs, selected_tab->data);
                g_list_free_1(selected_tab);
#endif
            }
        }
        int endpointType = trafficTab()->currentItemData(ATapDataModel::ENDPOINT_DATATYPE).toInt();

        /* endpoints allowing I/O Graph */
        switch(endpointType) {
            case CONVERSATION_TCP:
            case CONVERSATION_UDP:
            case CONVERSATION_IP:
            case CONVERSATION_IPV6:
            case CONVERSATION_ETH:
                iograph = true;
                qlonglong selectedCount = trafficTab()->countSelectedItems(ATapDataModel::ENDPOINT_DATATYPE);
                if(selectedCount>1) {
                    follow = false;
                }
                break;
        }
    }

    follow_bt_->setEnabled(follow);
    graph_bt_->setEnabled(selected.isValid());
    evidence_action_->setEnabled(selected.isValid());
    if (!selected.isValid() || evidence_stream_ != selected.data(ATapDataModel::CONVERSATION_ID).toUInt()) evidence_panel_->hide();
    iograph_bt_->setEnabled(iograph);

    TrafficTableDialog::currentTabChanged();
}

void ConversationDialog::on_buttonBox_helpRequested()
{
    mainApp->helpTopicAction(HELP_STATS_CONVERSATIONS_DIALOG);
}

void init_conversation_table(struct register_ct* ct, const char *filter)
{
    mainApp->emitStatCommandSignal("Conversations", filter, GINT_TO_POINTER(get_conversation_proto_id(ct)));
}
