/* follow_stream_action.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <config.h>

#include <epan/epan_dissect.h>
#include <epan/packet_info.h>
#include <epan/packet.h>
#include <file.h>
#include "follow_stream_action.h"

#include <utility>

#include <ui/qt/utils/qt_ui_utils.h>

FollowStreamAction::FollowStreamAction(QObject *parent, register_follow_t *follow) :
    QAction(parent),
    follow_(follow)
{
    if (follow_) {
          setText(tr("%1 Stream").arg(proto_get_protocol_short_name(find_protocol_by_id(get_follow_proto_id(follow)))));
    }
}

bool FollowStreamAction::appliesTo(const packet_info &pi) const
{
    // A QUIC handshake contains TLS, but there is no TLS stream to follow.
    return proto_is_frame_protocol(pi.layers, filterName()) &&
           !(g_strcmp0(filterName(), "tls") == 0 && proto_is_frame_protocol(pi.layers, "quic"));
}

bool FollowStreamAction::addStream(epan_dissect_t *edt)
{
    if (!appliesTo(edt->pi)) return false;

    Stream stream;
    stream.filter = gchar_free_to_qstring(get_follow_conv_func(follow_)(
            edt, &edt->pi, &stream.number, &stream.substream));
    if (stream.filter.isEmpty()) return false;
    // The conversation filter also distinguishes substreams and non-indexed
    // followers such as SIP, where the numeric stream ID alone is insufficient.
    for (const auto &existing : std::as_const(streams_)) {
        if (existing.filter == stream.filter) return true;
    }
    streams_.append(stream);
    return true;
}

void FollowStreamAction::updateForSelection(const QList<FollowStreamAction *> &actions,
                                             capture_file *cf, const QList<frame_data *> &frames)
{
    for (auto *action : actions) action->streams_.clear();
    if (frames.size() <= 1) {
        for (auto *action : actions) {
            action->setEnabled(frames.size() == 1 && cf && cf->edt && action->appliesTo(cf->edt->pi));
        }
        return;
    }

    auto common = actions;
    if (!cf || !cf->epan || !cf->provider.wth || cf->read_lock || frames.size() > maxSelectedPackets) {
        common.clear();
    } else {
        // Multi-selection has no current dissection. Read just the selected
        // records, without running taps or updating the packet list columns.
        wtap_rec rec;
        wtap_rec_init(&rec, DEFAULT_INIT_BUFFER_SIZE_2048);
        epan_dissect_t edt;
        epan_dissect_init(&edt, cf->epan, true, true);
        for (auto *frame : frames) {
            if (!cf_read_record_no_alert(cf, frame, &rec)) {
                common.clear();
                break;
            }
            epan_dissect_run(&edt, cf->cd_t, &rec, frame, nullptr);
            common.removeIf([&edt](FollowStreamAction *action) { return !action->addStream(&edt); });
            epan_dissect_reset(&edt);
            wtap_rec_reset(&rec);
            if (common.isEmpty()) break;
        }
        epan_dissect_cleanup(&edt);
        wtap_rec_cleanup(&rec);
    }
    for (auto *action : actions) {
        if (!common.contains(action)) action->streams_.clear();
        action->setEnabled(!action->streams_.isEmpty());
    }
}
