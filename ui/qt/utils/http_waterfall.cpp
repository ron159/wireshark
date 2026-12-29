/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include "http_waterfall.h"
#include "packet_batch_reader.h"

#include <algorithm>
#include <cstring>

namespace HttpWaterfall {
namespace {
enum Field {
    Tcp, TcpReset, Http, Method, Host, Path, Status, RequestIn, ResponseIn, Length,
    H2Stream, H2Id, H2Type, H2Method, Authority, H2Path, H2Status, H2Length, EndStream, H2Reset,
    Count
};
constexpr const char *names[] = {
    "tcp.stream", "tcp.flags.reset", "http", "http.request.method", "http.host",
    "http.request.uri", "http.response.code", "http.request_in", "http.response_in", "http.content_length",
    "http2.stream", "http2.streamid", "http2.type", "http2.headers.method",
    "http2.headers.authority", "http2.headers.path", "http2.headers.status",
    "http2.headers.content_length", "http2.flags.end_stream", "http2.rst_stream.error"
};
static_assert(std::size(names) == Count);

std::optional<qint64> timestamp(const frame_data &frame)
{
    // Keep nanoseconds integral, including for out-of-order timestamps.
    if (!frame.has_ts || frame.abs_ts.secs > 4500000000LL || frame.abs_ts.secs < -4500000000LL)
        return {};
    return static_cast<qint64>(frame.abs_ts.secs) * 1000000000 + frame.abs_ts.nsecs;
}

const proto_node *nextNode(const proto_node *node, const proto_node *root)
{
    if (node->first_child) return node->first_child;
    while (node != root && !node->next) node = node->parent;
    return node == root ? nullptr : node->next;
}

// A packet can contain several complete HTTP messages and several HTTP/2
// streams. Read each enclosing subtree separately, never zip field arrays.
struct Message {
    field_info *items[Count] = {};
    Message(const proto_node *root, const QVector<int> &fields)
    {
        for (const auto *node = root->first_child; node; node = nextNode(node, root)) {
            if (!node->finfo) continue;
            const int index = static_cast<int>(fields.indexOf(node->finfo->hfinfo->id));
            if (index >= 0 && !items[index]) items[index] = node->finfo;
        }
    }
    quint32 number(Field key) const { return items[key] ? fvalue_get_uinteger(items[key]->value) : 0; }
    QString text(Field key) const
    {
        if (!items[key]) return {};
        const char *s = fvalue_get_string(items[key]->value);
        return s ? QString::fromUtf8(s, static_cast<int>(strnlen(s, 4096))) : QString();
    }
};
} // namespace

std::optional<qint64> Request::elapsed() const
{
    if (startNs && responseNs && *responseNs >= *startNs) return *responseNs - *startNs;
    return {};
}

Analyzer::Analyzer()
{
    for (const auto *name : names) fields_.append(proto_registrar_get_id_byname(name));
}

void Analyzer::addPacket(const PacketBatchReader &reader, const frame_data &frame)
{
    const auto *tcpField = reader.field(fields_[Tcp]);
    if (!tcpField) return;
    const quint32 tcp = fvalue_get_uinteger(tcpField->value);
    const auto *reset = reader.field(fields_[TcpReset]);
    const bool tcpReset = reset && fvalue_get_uinteger64(reset->value);
    if (!tcpReset && !reader.field(fields_[Http]) && !reader.field(fields_[H2Stream])) return;
    const auto time = timestamp(frame);
    auto includeTime = [&] {
        if (!time) return;
        if (!haveTime_) first_ = last_ = *time;
        first_ = std::min(first_, *time);
        last_ = std::max(last_, *time);
        haveTime_ = true;
    };
    for (const auto *node = reader.tree()->first_child; node; node = nextNode(node, reader.tree())) {
        if (!node->finfo) continue;
        const int id = node->finfo->hfinfo->id;
        const bool h2 = id == fields_[H2Stream];
        if (!h2 && id != fields_[Http]) continue;
        const Message message(node, fields_);
        const quint32 stream = h2 ? message.number(H2Id) : 0;
        if (h2 && (!stream || message.number(H2Type) == 5)) continue; // PUSH_PROMISE
        const auto key = [tcp](quint32 value) { return (quint64(tcp) << 32) | value; };
        const auto method = h2 ? H2Method : Method;
        if (message.items[method]) {
            if (h2 && streams_.contains(key(stream))) continue;
            if (requests_.size() >= 150000 || textSize_ >= 32 * 1024 * 1024) {
                limited_ = true;
                return;
            }
            Request request;
            request.frame = frame.num;
            request.tcp = tcp;
            request.stream = stream;
            request.startNs = time;
            request.method = message.text(method);
            request.path = message.text(h2 ? H2Path : Path);
            request.host = message.text(h2 ? Authority : Host);
            request.expected = message.number(ResponseIn);
            textSize_ += request.method.size() + request.host.size() + request.path.size();
            int row = static_cast<int>(requests_.size());
            requests_.append(request);
            open_[tcp].insert(row);
            if (h2) streams_.insert(key(stream), row);
            else pending_[key(frame.num)].append(row);
            includeTime();
            continue;
        }

        const int status = static_cast<int>(message.number(h2 ? H2Status : Status));
        if (status && status < 200 && status != 101) continue;
        int row = -1;
        if (h2) {
            row = streams_.value(key(stream), -1);
        } else if (status && message.number(RequestIn)) {
            auto it = pending_.find(key(message.number(RequestIn)));
            if (it == pending_.end()) continue;
            // HTTP/1 pipelined messages can share a request frame. Prefer
            // explicit forward links, then use response order within it.
            auto &queue = it.value();
            auto match = std::find_if(queue.begin(), queue.end(), [&](int index) {
                return requests_.at(index).expected == frame.num;
            });
            if (match == queue.end()) match = queue.begin();
            row = *match;
            queue.erase(match);
            if (queue.isEmpty()) pending_.erase(it);
        }
        if (row < 0) continue;
        auto &request = requests_[row];
        if (request.reset || request.end) continue;
        if (status && !request.response) {
            changed_ = std::min(changed_, row);
            request.response = frame.num;
            request.responseNs = time;
            request.status = status;
            request.responsePort = reader.info().srcport;
            if (const auto *length = message.items[h2 ? H2Length : Length])
                request.contentLength = fvalue_get_uinteger64(length->value);
            if (!h2) open_[tcp].remove(row);
            includeTime();
        }
        if (h2 && message.items[H2Reset]) {
            changed_ = std::min(changed_, row);
            request.reset = frame.num;
            open_[tcp].remove(row);
        } else if (h2 && request.response && message.items[EndStream] &&
                   fvalue_get_uinteger64(message.items[EndStream]->value) &&
                   (status || (request.responsePort == reader.info().srcport && reader.info().srcport != reader.info().destport))) {
            changed_ = std::min(changed_, row);
            request.end = frame.num;
            request.endNs = time;
            open_[tcp].remove(row);
            includeTime();
        }
    }
    if (tcpReset) {
        const auto rows = open_.take(tcp);
        for (int row : rows) {
            changed_ = std::min(changed_, row);
            requests_[row].reset = frame.num;
        }
    }
}
} // namespace HttpWaterfall
