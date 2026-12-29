/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "anettrace.h"

#include <QCoreApplication>
#include <QFile>
#include <QHostAddress>
#include <QtEndian>
#include <algorithm>
#include <limits>
#include <utility>

// The native AnetTrace exporter appends ordinary Perfetto TracePackets.
// Only decode the clock, descriptors, interning and TrackEvent messages
// needed here. No subprocess, Perfetto service or device is needed to read.
namespace AnetTrace {
namespace {
QString tr(const char *text) { return QCoreApplication::translate("AnetTrace", text); }
constexpr int MaxEvents = 2000000;
constexpr int MaxTracks = 250000;
constexpr int MaxLinks = 2000000;
constexpr qint64 MaxPacket = 64 * 1024 * 1024;
constexpr qint64 MaxSkew = 20000000; // 20 ms between local tracing and packet observation

struct Field {
    quint32 id = 0;
    quint64 value = 0;
    QByteArrayView data;
};

// All views are borrowed from the current TracePacket. A message cannot
// extend past its parent. Bound varints to 64 bits and reject groups.
class Proto {
public:
    explicit Proto(QByteArrayView bytes) : rest_(bytes) {}
    bool next(Field &field)
    {
        if (rest_.isEmpty() || !valid_) return false;
        field = {};
        quint64 tag;
        if (!varint(tag) || tag < 8 || tag > 0xffffffffU) return valid_ = false;
        field.id = static_cast<quint32>(tag >> 3);
        quint64 size = 0;
        switch (tag & 7) {
        case 0: valid_ = varint(field.value); return valid_;
        case 1: size = 8; break;
        case 2: if (!varint(size)) return valid_ = false; break;
        case 5: size = 4; break;
        default: return valid_ = false;
        }
        if (size > static_cast<quint64>(rest_.size())) return valid_ = false;
        if ((tag & 7) == 2) field.data = rest_.first(static_cast<qsizetype>(size));
        rest_ = rest_.sliced(static_cast<qsizetype>(size));
        return true;
    }
    bool valid() const { return valid_; }
private:
    bool varint(quint64 &value)
    {
        value = 0;
        for (int shift = 0; shift < 64 && !rest_.isEmpty(); shift += 7) {
            const auto byte = static_cast<quint8>(rest_.front());
            rest_ = rest_.sliced(1);
            if (shift == 63 && byte > 1) return false;
            value |= quint64(byte & 127) << shift;
            if (!(byte & 128)) return true;
        }
        return false;
    }
    QByteArrayView rest_;
    bool valid_ = true;
};

bool endpoint(QByteArrayView text, QHostAddress &address, quint16 &port)
{
    if (text.isEmpty() || text.size() > 96) return false;
    const auto colon = text.lastIndexOf(':');
    if (colon < 1 || colon + 1 == text.size()) return false;
    const auto number = text.sliced(colon + 1);
    if (number.size() > 5 || !std::all_of(number.begin(), number.end(), [](char c) { return c >= '0' && c <= '9'; }))
        return false;
    bool ok;
    port = number.toByteArray().toUShort(&ok);
    auto host = text.first(colon);
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') host = host.sliced(1, host.size() - 2);
    return ok && address.setAddress(QString::fromLatin1(host));
}

struct Clock { qint64 ticks, realtime; };
struct Link {
    quint64 owner = 0;
    int key = -1;
    bool ambiguous = false;
    void associate(int tupleId, quint64 track)
    {
        if (tupleId >= 0) {
            if (key >= 0 && key != tupleId) ambiguous = true;
            key = tupleId;
        }
        if (track) {
            if (owner && owner != track) ambiguous = true;
            owner = track;
        }
    }
};
struct Sequence {
    QHash<quint64, QByteArray> categories, names;
    QHash<QByteArray, int> links;
};
struct Packet {
    quint64 track;
    qint64 time;
    int clock, key, call, flow, socket;
};
struct Args {
    QByteArrayView src, dst, flow, call, sock, protocol;
    bool error = false;
};

class Decoder {
public:
    Trace run(const QString &path, const Cancellation &cancel);
private:
    bool packet(QByteArrayView bytes);
    bool snapshot(QByteArrayView bytes);
    bool descriptor(QByteArrayView bytes);
    bool intern(QByteArrayView bytes, Sequence &sequence);
    bool event(QByteArrayView bytes, Sequence &sequence, quint64 time, quint64 clock);
    bool annotation(QByteArrayView bytes, const Sequence &sequence, Args &args);
    void resolve(const Cancellation &cancel);
    qint64 epoch(const Packet &event) const;
    Trace result_;
    QHash<quint64, Sequence> sequences_;
    QHash<quint64, quint64> parents_;
    QHash<quint64, Thread> threads_;
    QVector<Clock> monotonic_, boot_;
    QHash<QByteArray, int> tupleIds_;
    QVector<QByteArray> keys_;
    QVector<Link> links_;
    QVector<Packet> events_;
    int internCount_ = 0;
    bool limited_ = false;
};

bool Decoder::snapshot(QByteArrayView bytes)
{
    quint64 real = 0, monotonic = 0, boot = 0;
    Proto snapshot(bytes);
    Field f;
    while (snapshot.next(f)) {
        if (f.id != 1) continue;
        Proto clock(f.data);
        Field c;
        quint64 id = 0, time = 0, unit = 1;
        bool incremental = false;
        while (clock.next(c)) {
            if (c.id == 1) id = c.value;
            if (c.id == 2) time = c.value;
            if (c.id == 3) incremental = c.value != 0;
            if (c.id == 4) unit = c.value;
        }
        if (!clock.valid()) return false;
        if (incremental || !unit || time > quint64(std::numeric_limits<qint64>::max()) / unit) continue;
        if (id == 1) real = time * unit;
        if (id == 3) monotonic = time * unit;
        if (id == 6) boot = time * unit;
    }
    if (real && monotonic) monotonic_.append({qint64(monotonic), qint64(real)});
    if (real && boot) boot_.append({qint64(boot), qint64(real)});
    if (monotonic_.size() + boot_.size() > MaxTracks) limited_ = true;
    return snapshot.valid();
}

bool Decoder::descriptor(QByteArrayView bytes)
{
    Proto descriptor(bytes);
    Field f;
    quint64 uuid = 0, parent = 0;
    QByteArrayView label, thread;
    while (descriptor.next(f)) {
        if (f.id == 1) uuid = f.value;
        if (f.id == 2) label = f.data;
        if (f.id == 4) thread = f.data;
        if (f.id == 5) parent = f.value;
    }
    if (!descriptor.valid()) return false;
    if (!uuid) return true;
    if (label == "Network" && parent && parent != uuid) parents_.insert(uuid, parent);
    if (!thread.isEmpty()) {
        Proto owner(thread);
        quint64 tid = 0, pid = 0;
        QByteArrayView name;
        while (owner.next(f)) {
            if (f.id == 1) pid = f.value;
            if (f.id == 2) tid = f.value;
            if (f.id == 5) name = f.data;
        }
        if (!owner.valid()) return false;
        // The child's display label is never a thread name. Even if the name
        // is unavailable, retain only an identity from the parent descriptor.
        if (pid && tid && pid <= 0x7fffffff && tid <= 0x7fffffff) {
            if (name.isEmpty()) name = label;
            if (name.size() > 256) name = name.first(256);
            QString text = QString::fromUtf8(name).simplified();
            text.remove(QChar::Null);
            if (text == QStringLiteral("Network") && label == "Network") text.clear();
            threads_.insert(uuid, {quint32(pid), quint32(tid), text});
        }
    }
    if (parents_.size() + threads_.size() > MaxTracks) limited_ = true;
    return true;
}

bool Decoder::intern(QByteArrayView bytes, Sequence &sequence)
{
    Proto interned(bytes);
    Field f;
    while (interned.next(f)) {
        if (f.id != 1 && f.id != 3) continue;
        Proto entry(f.data);
        Field e;
        QByteArrayView name;
        quint64 iid = 0;
        while (entry.next(e)) {
            if (e.id == 1) iid = e.value;
            if (e.id == 2) name = e.data;
        }
        if (!entry.valid()) return false;
        if (!iid || name.size() > 128) continue;
        if (++internCount_ > MaxTracks) { limited_ = true; return false; }
        (f.id == 1 ? sequence.categories : sequence.names).insert(iid, name.toByteArray());
    }
    return interned.valid();
}

bool Decoder::annotation(QByteArrayView bytes, const Sequence &sequence, Args &args)
{
    Proto annotation(bytes);
    Field f;
    quint64 iid = 0;
    QByteArrayView name, value;
    while (annotation.next(f)) {
        if (f.id == 1) iid = f.value;
        if (f.id == 10) name = f.data;
        if (f.id == 6) value = f.data;
    }
    if (iid) {
        const auto found = sequence.names.constFind(iid);
        if (found != sequence.names.cend()) name = found.value();
    }
    if (name == "src") args.src = value;
    if (name == "dst") args.dst = value;
    if (name == "flow") args.flow = value;
    if (name == "call") args.call = value;
    if (name == "sock") args.sock = value;
    if (name == "proto_l4") args.protocol = value;
    if (name == "error" || (name == "incomplete" && value == "true")) args.error = true;
    return annotation.valid();
}

bool Decoder::event(QByteArrayView bytes, Sequence &sequence, quint64 time, quint64 clock)
{
    Proto event(bytes);
    Field f;
    quint64 type = 0, track = 0;
    QByteArrayView category;
    while (event.next(f)) {
        if (f.id == 9) type = f.value;
        if (f.id == 11) track = f.value;
        if (f.id == 22) category = f.data;
        if (f.id == 3) {
            auto found = sequence.categories.constFind(f.value);
            if (found != sequence.categories.cend()) category = found.value();
        }
    }
    if (!event.valid()) return false;
    const bool syscall = type == 1 && category == "anettrace.syscall";
    const bool packet = type == 3 && (category == "anettrace.packet" || category == "anettrace.packet.drop");
    if (!track || (!syscall && !packet)) return true; // Exclude socket mirrors and other lanes.
    Args args;
    Proto details(bytes);
    while (details.next(f)) {
        if (f.id == 4 && !annotation(f.data, sequence, args)) return false;
    }
    if (args.error) return true;

    int key = -1;
    if (packet) {
        int proto = 0;
        if (args.flow.startsWith("tcp-") || args.protocol == "6") proto = 6;
        else if (args.flow.startsWith("udp-") || args.flow.startsWith("dns-") || args.protocol == "17") proto = 17;
        QHostAddress src, dst;
        quint16 sport, dport;
        if (!proto || !time || time > quint64(std::numeric_limits<qint64>::max()) ||
                (clock != 1 && clock != 3 && clock != 6) ||
                !endpoint(args.src, src, sport) || !endpoint(args.dst, dst, dport)) {
            ++result_.skipped;
            return true;
        }
        const auto binary = tuple(proto, src, sport, dst, dport);
        const auto existing = tupleIds_.constFind(binary);
        if (existing == tupleIds_.cend()) {
            if (keys_.size() >= MaxTracks) { limited_ = true; return false; }
            key = static_cast<int>(keys_.size());
            tupleIds_.insert(binary, key);
            keys_.append(binary);
        } else {
            key = existing.value();
        }
    }
    auto link = [&](char kind, QByteArrayView id) -> int {
        if (id.isEmpty() || id.size() > 64 || (kind == 'f' && id.endsWith("-0"))) return -1;
        QByteArray name(1, kind);
        name.append(id.data(), id.size());
        auto existing = sequence.links.constFind(name);
        int index;
        if (existing == sequence.links.cend()) {
            if (links_.size() >= MaxLinks) { limited_ = true; return -1; }
            index = static_cast<int>(links_.size());
            links_.append(Link{});
            sequence.links.insert(name, index);
        } else {
            index = existing.value();
        }
        links_[index].associate(key, syscall ? track : 0);
        return index;
    };
    const int call = link('c', args.call);
    const int flow = link('f', args.flow);
    const int socket = link('s', args.sock);
    if (packet) {
        if (events_.size() >= MaxEvents) { limited_ = true; return false; }
        events_.append({track, qint64(time), int(clock), key, call, flow, socket});
    }
    return true;
}

bool Decoder::packet(QByteArrayView bytes)
{
    Proto p(bytes);
    Field f;
    quint64 time = 0, clock = 6, id = 0;
    bool clear = false;
    QByteArrayView eventData, interned;
    while (p.next(f)) {
        switch (f.id) {
        case 6: if (!snapshot(f.data)) return false; break;
        case 8: time = f.value; break;
        case 10: id = f.value; break;
        case 11: eventData = f.data; break;
        case 12: interned = f.data; break;
        case 13: clear = (f.value & 1) != 0; break;
        case 58: clock = f.value; break;
        case 60: if (!descriptor(f.data)) return false; break;
        default: break;
        }
        if (limited_) return false;
    }
    if (!p.valid()) return false;
    if (clear) sequences_.remove(id);
    if (eventData.isEmpty() && interned.isEmpty()) return true;
    if (sequences_.size() >= 65536 && !sequences_.contains(id)) { limited_ = true; return false; }
    auto &sequence = sequences_[id];
    if (!interned.isEmpty() && !intern(interned, sequence)) return false;
    return eventData.isEmpty() || event(eventData, sequence, time, clock);
}

qint64 Decoder::epoch(const Packet &event) const
{
    if (event.clock == 1) return event.time;
    const auto &clocks = event.clock == 3 ? monotonic_ : boot_;
    if (clocks.isEmpty()) return -1;
    auto next = std::upper_bound(clocks.cbegin(), clocks.cend(), event.time,
                                 [](qint64 t, const Clock &point) { return t < point.ticks; });
    if (next != clocks.cbegin()) --next;
    const qint64 delta = event.time - next->ticks;
    if (delta > std::numeric_limits<qint64>::max() - next->realtime) return -1;
    return next->realtime + delta;
}

void Decoder::resolve(const Cancellation &cancel)
{
    const auto earlier = [](const Clock &a, const Clock &b) { return a.ticks < b.ticks; };
    std::stable_sort(monotonic_.begin(), monotonic_.end(), earlier);
    std::stable_sort(boot_.begin(), boot_.end(), earlier);
    for (auto it = parents_.cbegin(); it != parents_.cend(); ++it) {
        const auto parent = threads_.constFind(it.value());
        if (parent == threads_.cend()) continue;
        // Kernel packet processing can run in interrupt context. Its thread
        // is not the socket's application thread.
        const auto &name = parent->name;
        if (parent->pid == 2 || name.startsWith(QStringLiteral("ksoftirqd/")) ||
                name.startsWith(QStringLiteral("kworker/")) || name.startsWith(QStringLiteral("swapper/"))) continue;
        result_.threads.insert(it.key(), *parent);
    }
    int unaligned = 0;
    for (const auto &p : std::as_const(events_)) {
        if (cancel && cancel->load()) return;
        if (!parents_.contains(p.track)) { ++result_.skipped; continue; }
        const auto ns = epoch(p);
        if (ns <= 0) { ++unaligned; ++result_.skipped; continue; }
        quint64 owner = 0;
        // Calls may be emitted after the packet. Broader links only count
        // when they identify exactly one tuple and one application thread.
        for (int index : {p.call, p.flow, p.socket}) {
            if (index < 0) continue;
            const auto &link = links_.at(index);
            if (!link.ambiguous && link.key == p.key && result_.threads.contains(link.owner)) {
                owner = link.owner;
                break;
            }
        }
        if (!owner && !result_.threads.contains(p.track)) { ++result_.skipped; continue; }
        result_.packets[keys_.at(p.key)].append({ns, owner ? owner : p.track, owner != 0});
    }
    if (result_.packets.isEmpty()) {
        result_.error = unaligned ? tr("No clock snapshot connects the network events to capture time.")
                                  : tr("No usable TCP or UDP events on AnetTrace Network tracks were found.");
    }
}

Trace Decoder::run(const QString &path, const Cancellation &cancel)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        result_.error = file.errorString();
        return std::move(result_);
    }
    // Trace contains repeated length-delimited TracePacket fields (#1).
    // Stream them so unrelated Android system data is not retained.
    QByteArray buffer;
    const qint64 total = file.size();
    bool valid = true;
    while (file.pos() < total && valid && !limited_) {
        if (cancel && cancel->load()) return {};
        char byte;
        if (!file.getChar(&byte) || byte != 0x0a) { valid = false; break; }
        quint64 length = 0;
        for (int shift = 0; ; shift += 7) {
            if (shift > 28 || !file.getChar(&byte)) { valid = false; break; }
            length |= quint64(byte & 127) << shift;
            if (!(byte & 128)) break;
        }
        if (!valid || length > quint64(total - file.pos())) { valid = false; break; }
        if (length > quint64(MaxPacket)) { limited_ = true; break; }
        buffer.resize(static_cast<qsizetype>(length));
        valid = file.read(buffer.data(), buffer.size()) == buffer.size() && packet(buffer);
    }
    if (limited_) result_.error = tr("AnetTrace data exceeds the size or event limit.");
    else if (!valid || !total) result_.error = tr("Invalid or truncated Perfetto trace.");
    else resolve(cancel);
    return std::move(result_);
}
} // namespace

Trace read(const QString &path, const Cancellation &cancel)
{
    return Decoder().run(path, cancel);
}

QByteArray tuple(int protocol, const QHostAddress &src, quint16 sport, const QHostAddress &dst, quint16 dport)
{
    auto endpointKey = [](const QHostAddress &address, quint16 port) {
        const auto ip = address.toIPv6Address();
        QByteArray bytes(reinterpret_cast<const char *>(ip.c), 16);
        char portBytes[2];
        qToBigEndian(port, portBytes);
        bytes.append(portBytes, 2);
        return bytes;
    };
    if ((protocol != 6 && protocol != 17) || src.isNull() || dst.isNull()) return {};
    const auto a = endpointKey(src, sport);
    const auto b = endpointKey(dst, dport);
    QByteArray key(1, static_cast<char>(protocol));
    key.reserve(37);
    if (a < b) key.append(a).append(b);
    else key.append(b).append(a);
    return key;
}

Matcher::Matcher(Trace trace) : trace_(std::move(trace)) {}

bool Matcher::add(quint32 frame, const QByteArray &key, qint64 epochNs, quint32 stream)
{
    if (!trace_.packets.contains(key) || epochNs <= 0) return true;
    if (result_.frames.size() >= 8000000) return false;
    auto &bucket = buckets_[key];
    auto id = bucket.streamIds.constFind(stream);
    int index;
    if (id == bucket.streamIds.cend()) {
        if (result_.streams.size() >= MaxTracks) return false;
        index = static_cast<int>(result_.streams.size());
        result_.streams.append(Attribution{});
        bucket.streamIds.insert(stream, index);
    } else {
        index = id.value();
    }
    bucket.packets.append({epochNs, index});
    result_.frames.append({frame, index});
    return true;
}

Matches Matcher::finish(const Cancellation &cancel)
{
    for (auto it = buckets_.begin(); it != buckets_.end(); ++it) {
        if (cancel && cancel->load()) return {};
        auto &times = it->packets;
        std::sort(times.begin(), times.end(), [](const Timed &a, const Timed &b) { return a.epochNs < b.epochNs; });
        // Coarse capture timestamps can put several different connections
        // at the same instant. Make the entire instant ambiguous.
        qsizetype distinct = 0;
        for (const auto &point : std::as_const(times)) {
            if (distinct && times.at(distinct - 1).epochNs == point.epochNs) {
                if (times.at(distinct - 1).stream != point.stream) times[distinct - 1].stream = -1;
            } else {
                times[distinct++] = point;
            }
        }
        times.resize(distinct);
        const auto observations = trace_.packets.constFind(it.key());
        if (observations == trace_.packets.cend()) continue;
        for (const auto &sample : *observations) {
            auto after = std::lower_bound(times.cbegin(), times.cend(), sample.epochNs,
                                          [](const Timed &a, qint64 time) { return a.epochNs < time; });
            auto nearest = after;
            if (after != times.cbegin()) {
                const auto before = after - 1;
                if (after == times.cend() || sample.epochNs - before->epochNs < after->epochNs - sample.epochNs)
                    nearest = before;
                else if (before->stream != after->stream && sample.epochNs - before->epochNs == after->epochNs - sample.epochNs)
                    continue;
            }
            if (nearest->stream < 0 || std::abs(nearest->epochNs - sample.epochNs) > MaxSkew) continue;
            auto &match = result_.streams[nearest->stream];
            if (match.syscall && !sample.syscall) continue;
            if (!match.syscall && sample.syscall) {
                match = {};
                match.syscall = true;
            }
            const auto owner = trace_.threads.constFind(sample.track);
            if (owner == trace_.threads.cend()) continue;
            if (std::none_of(match.threads.cbegin(), match.threads.cend(), [&](const Thread &t) {
                return t.pid == owner->pid && t.tid == owner->tid;
            })) {
                if (match.threads.size() < 32) match.threads.append(*owner);
                else match.truncated = true;
            }
        }
    }
    for (auto &s : result_.streams) {
        if (s.threads.isEmpty()) continue;
        ++result_.matchedStreams;
        if (!s.syscall) ++result_.observedOnly;
        std::sort(s.threads.begin(), s.threads.end(), [](const Thread &a, const Thread &b) {
            return a.pid != b.pid ? a.pid < b.pid : a.tid < b.tid;
        });
    }
    for (const auto &ref : std::as_const(result_.frames))
        if (!result_.streams.at(ref.stream).threads.isEmpty()) ++result_.matched;
    return std::move(result_);
}

const Attribution *Matches::lookup(quint32 frame) const
{
    auto it = std::lower_bound(frames.cbegin(), frames.cend(), frame,
                               [](const Frame &entry, quint32 n) { return entry.number < n; });
    if (it == frames.cend() || it->number != frame) return nullptr;
    const auto &attribution = streams.at(it->stream);
    return attribution.threads.isEmpty() ? nullptr : &attribution;
}
} // namespace AnetTrace
