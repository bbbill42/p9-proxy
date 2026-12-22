#include "p9.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sstream>
#include <stdexcept>
#include <sys/socket.h>
#include <unistd.h>

namespace p9proxy::p9 {
namespace {

constexpr uint32_t kNonFlatModeMask = DMDIR | DMAPPEND | DMEXCL | DMMOUNT |
                                      DMAUTH | DMTMP | DMSYMLINK | DMDEVICE |
                                      DMNAMEDPIPE | DMSOCKET;

void append8(std::vector<unsigned char>& out, uint8_t value)
{
    out.push_back(value);
}

void append_le16(std::vector<unsigned char>& out, uint16_t value)
{
    out.push_back(static_cast<unsigned char>(value & 0xff));
    out.push_back(static_cast<unsigned char>((value >> 8) & 0xff));
}

void append_le32(std::vector<unsigned char>& out, uint32_t value)
{
    for (int shift = 0; shift < 32; shift += 8) {
        out.push_back(static_cast<unsigned char>((value >> shift) & 0xff));
    }
}

void append_le64(std::vector<unsigned char>& out, uint64_t value)
{
    append_le32(out, static_cast<uint32_t>(value & 0xffffffffULL));
    append_le32(out, static_cast<uint32_t>(value >> 32));
}

void append_string(std::vector<unsigned char>& out, const std::string& value)
{
    if (value.size() > UINT16_MAX) {
        throw std::runtime_error("9P string too long");
    }
    append_le16(out, static_cast<uint16_t>(value.size()));
    out.insert(out.end(), value.begin(), value.end());
}

void append_qid(std::vector<unsigned char>& out, const Qid& qid)
{
    append8(out, qid.type);
    append_le32(out, qid.version);
    append_le64(out, qid.path);
}

ReadStatus read_exact(int fd,
                      unsigned char* data,
                      std::size_t length,
                      std::string& error,
                      ReadProgress* progress)
{
    std::size_t done = 0;
    while (done < length) {
        ssize_t count = read(fd, data + done, length - done);
        if (count > 0) {
            if (progress) progress->store(std::chrono::steady_clock::now(), std::memory_order_relaxed);
            done += static_cast<std::size_t>(count);
            continue;
        }
        if (count == 0) {
            if (done == 0) {
                return ReadStatus::Eof;
            }
            error = "connection closed in the middle of a 9P frame";
            return ReadStatus::Error;
        }
        if (errno == EINTR) {
            continue;
        }
        error = std::strerror(errno);
        return ReadStatus::Error;
    }

    return ReadStatus::Ok;
}

class Cursor {
public:
    explicit Cursor(const Frame& frame) : Cursor(frame.bytes, 7, frame.bytes.size()) {}
    Cursor(const std::vector<unsigned char>& bytes, size_t pos, size_t end)
        : data_(bytes), pos_(pos), end_(end) {}

    uint8_t read8()
    {
        require(1);
        return data_[pos_++];
    }

    uint16_t read16()
    {
        require(2);
        uint16_t value = read_le16(data_.data() + pos_);
        pos_ += 2;
        return value;
    }

    uint32_t read32()
    {
        require(4);
        uint32_t value = read_le32(data_.data() + pos_);
        pos_ += 4;
        return value;
    }

    uint64_t read64()
    {
        require(8);
        uint64_t value = read_le64(data_.data() + pos_);
        pos_ += 8;
        return value;
    }

    std::string read_string()
    {
        uint16_t length = read16();
        require(length);
        std::string value(reinterpret_cast<const char*>(data_.data() + pos_),
                          length);
        pos_ += length;
        return value;
    }

    void skip_string()
    {
        size_t length = read16();
        require(length);
        pos_ += length;
    }

    Qid read_qid()
    {
        Qid qid;
        qid.type = read8();
        qid.version = read32();
        qid.path = read64();
        return qid;
    }

    std::size_t pos() const
    {
        return pos_;
    }

    void require(std::size_t count) const
    {
        if (pos_ > end_ || count > end_ - pos_) {
            throw std::runtime_error("short 9P frame");
        }
    }

private:
    const std::vector<unsigned char>& data_;
    std::size_t pos_, end_;
};

StatInfo read_stat_fields(Cursor& cursor)
{
    cursor.read16(); // type
    cursor.read32(); // dev
    StatInfo stat;
    stat.qid = cursor.read_qid();
    stat.mode = cursor.read32();
    cursor.read32(); // atime
    stat.mtime = cursor.read32();
    stat.length = cursor.read64();
    return stat;
}

} // namespace

uint16_t read_le16(const unsigned char* data)
{
    return static_cast<uint16_t>(data[0]) |
           static_cast<uint16_t>(static_cast<uint16_t>(data[1]) << 8);
}

uint32_t read_le32(const unsigned char* data)
{
    return static_cast<uint32_t>(data[0]) |
           (static_cast<uint32_t>(data[1]) << 8) |
           (static_cast<uint32_t>(data[2]) << 16) |
           (static_cast<uint32_t>(data[3]) << 24);
}

uint64_t read_le64(const unsigned char* data)
{
    return static_cast<uint64_t>(read_le32(data)) |
           (static_cast<uint64_t>(read_le32(data + 4)) << 32);
}

Frame make_frame(uint8_t type,
                 uint16_t tag,
                 const std::vector<unsigned char>& payload)
{
    Frame frame;
    uint32_t size = static_cast<uint32_t>(7 + payload.size());

    append_le32(frame.bytes, size);
    append8(frame.bytes, type);
    append_le16(frame.bytes, tag);
    frame.bytes.insert(frame.bytes.end(), payload.begin(), payload.end());
    frame.type = type;
    frame.tag = tag;
    return frame;
}

Frame retag_frame(Frame frame, uint16_t tag)
{
    if (frame.bytes.size() >= 7) {
        frame.bytes[5] = static_cast<unsigned char>(tag & 0xff);
        frame.bytes[6] = static_cast<unsigned char>((tag >> 8) & 0xff);
    }
    frame.tag = tag;
    return frame;
}

Frame make_rversion(uint16_t tag, uint32_t msize, const std::string& version)
{
    std::vector<unsigned char> payload;
    append_le32(payload, msize);
    append_string(payload, version);
    return make_frame(Rversion, tag, payload);
}

Frame make_rerror(uint16_t tag, const std::string& error)
{
    std::vector<unsigned char> payload;
    append_string(payload, error);
    return make_frame(Rerror, tag, payload);
}

Frame make_rattach(uint16_t tag, const Qid& qid)
{
    std::vector<unsigned char> payload;
    append_qid(payload, qid);
    return make_frame(Rattach, tag, payload);
}

Frame make_rwalk(uint16_t tag, const std::vector<Qid>& qids)
{
    if (qids.size() > UINT16_MAX) {
        throw std::runtime_error("too many qids in Rwalk");
    }

    std::vector<unsigned char> payload;
    append_le16(payload, static_cast<uint16_t>(qids.size()));
    for (const Qid& qid : qids) {
        append_qid(payload, qid);
    }
    return make_frame(Rwalk, tag, payload);
}

Frame make_open_reply(uint8_t type, uint16_t tag, const Qid& qid, uint32_t iounit)
{
    std::vector<unsigned char> payload;
    append_qid(payload, qid);
    append_le32(payload, iounit);
    return make_frame(type, tag, payload);
}

Frame make_ropen(uint16_t tag, const Qid& qid, uint32_t iounit)
{
    return make_open_reply(Ropen, tag, qid, iounit);
}

Frame make_tversion(uint32_t msize, const std::string& version)
{
    std::vector<unsigned char> payload;
    append_le32(payload, msize);
    append_string(payload, version);
    return make_frame(Tversion, kNoTag, payload);
}

Frame make_tattach(uint16_t tag, uint32_t fid, const AttachRequest& attach)
{
    std::vector<unsigned char> payload;
    append_le32(payload, fid);
    append_le32(payload, UINT32_MAX);
    append_string(payload, attach.uname);
    append_string(payload, attach.aname);
    return make_frame(Tattach, tag, payload);
}

Frame make_twalk(uint16_t tag, uint32_t fid, uint32_t newfid,
                 const std::vector<std::string>& names)
{
    std::vector<unsigned char> payload;
    append_le32(payload, fid);
    append_le32(payload, newfid);
    append_le16(payload, names.size());
    for (const auto& name : names) append_string(payload, name);
    return make_frame(Twalk, tag, payload);
}

Frame make_topen(uint16_t tag, uint32_t fid, uint8_t mode)
{
    std::vector<unsigned char> payload;
    append_le32(payload, fid);
    append8(payload, mode);
    return make_frame(Topen, tag, payload);
}

Qid parse_response_qid(const Frame& frame)
{
    return Cursor(frame).read_qid();
}

uint32_t parse_iounit(const Frame& frame)
{
    Cursor cursor(frame);
    cursor.read_qid();
    return cursor.read32();
}

Frame make_tclunk(uint16_t tag, uint32_t fid)
{
    std::vector<unsigned char> payload;
    append_le32(payload, fid);
    return make_frame(Tclunk, tag, payload);
}

Frame make_tstat(uint16_t tag, uint32_t fid)
{
    std::vector<unsigned char> payload;
    append_le32(payload, fid);
    return make_frame(Tstat, tag, payload);
}

Frame make_tread(uint16_t tag, uint32_t fid, uint64_t offset, uint32_t count)
{
    std::vector<unsigned char> payload;
    append_le32(payload, fid);
    append_le64(payload, offset);
    append_le32(payload, count);
    return make_frame(Tread, tag, payload);
}

Frame make_rread(uint16_t tag, const std::vector<unsigned char>& data)
{
    return make_rread(tag, data.data(), data.size());
}

Frame make_rread(uint16_t tag, const unsigned char* data, std::size_t count)
{
    Frame reply;
    reply.type = Rread;
    reply.tag = tag;
    reply.bytes.reserve(11 + count);
    append_le32(reply.bytes, static_cast<uint32_t>(11 + count));
    append8(reply.bytes, Rread);
    append_le16(reply.bytes, tag);
    append_le32(reply.bytes, static_cast<uint32_t>(count));
    if (count) reply.bytes.insert(reply.bytes.end(), data, data + count);
    return reply;
}

Frame make_rclunk(uint16_t tag)
{
    return make_frame(Rclunk, tag, {});
}

Frame make_tflush(uint16_t tag, uint16_t oldtag)
{
    std::vector<unsigned char> payload;
    append_le16(payload, oldtag);
    return make_frame(Tflush, tag, payload);
}

Frame make_rflush(uint16_t tag)
{
    return make_frame(Rflush, tag, {});
}

Frame make_rstat(uint16_t tag, const std::vector<unsigned char>& stat)
{
    if (stat.size() > UINT16_MAX) {
        throw std::runtime_error("9P stat too long");
    }

    std::vector<unsigned char> payload;
    append_le16(payload, static_cast<uint16_t>(stat.size()));
    payload.insert(payload.end(), stat.begin(), stat.end());
    return make_frame(Rstat, tag, payload);
}

std::vector<unsigned char> make_stat(const StatEntry& stat)
{
    std::vector<unsigned char> body;
    append_le16(body, stat.type);
    append_le32(body, stat.dev);
    append_qid(body, stat.qid);
    append_le32(body, stat.mode);
    append_le32(body, stat.atime);
    append_le32(body, stat.mtime);
    append_le64(body, stat.length);
    append_string(body, stat.name);
    append_string(body, stat.uid);
    append_string(body, stat.gid);
    append_string(body, stat.muid);

    if (body.size() > UINT16_MAX) {
        throw std::runtime_error("9P stat too long");
    }

    std::vector<unsigned char> out;
    append_le16(out, static_cast<uint16_t>(body.size()));
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

ReadStatus read_frame(int fd,
                      std::size_t max_frame_size,
                      Frame& frame,
                      std::string& error,
                      ReadProgress* progress)
{
    unsigned char header[4];
    ReadStatus status = read_exact(fd, header, sizeof(header), error, progress);
    if (status != ReadStatus::Ok) {
        return status;
    }

    uint32_t size = read_le32(header);
    if (size < 7) {
        std::ostringstream message;
        message << "invalid 9P frame size " << size;
        error = message.str();
        return ReadStatus::Error;
    }
    if (size > max_frame_size) {
        std::ostringstream message;
        message << "9P frame size " << size << " exceeds limit "
                << max_frame_size;
        error = message.str();
        return ReadStatus::Error;
    }

    frame.bytes.assign(header, header + sizeof(header));
    frame.bytes.resize(size);

    status = read_exact(fd,
                        frame.bytes.data() + sizeof(header),
                        size - sizeof(header),
                        error, progress);
    if (status != ReadStatus::Ok) {
        return status;
    }

    frame.type = frame.bytes[4];
    frame.tag = read_le16(frame.bytes.data() + 5);
    return ReadStatus::Ok;
}

void set_tcp_nodelay(int fd)
{
    // Pipelined tags must be able to leave before the previous frame's ACK.
    int enabled = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled));
}

bool write_all(int fd, const unsigned char* data, std::size_t length)
{
    std::size_t done = 0;
    while (done < length) {
#ifdef MSG_NOSIGNAL
        ssize_t count = send(fd, data + done, length - done, MSG_NOSIGNAL);
#else
        ssize_t count = send(fd, data + done, length - done, 0);
#endif
        if (count > 0) {
            done += static_cast<std::size_t>(count);
            continue;
        }
        if (count == 0) {
            return false;
        }
        if (errno == EINTR) {
            continue;
        }
        return false;
    }

    return true;
}

VersionRequest parse_tversion(const Frame& frame)
{
    Cursor cursor(frame);
    VersionRequest request;
    request.msize = cursor.read32();
    request.version = cursor.read_string();
    return request;
}

uint32_t parse_rversion_msize(const Frame& frame)
{
    Cursor cursor(frame);
    return cursor.read32();
}

AttachRequest parse_tattach(const Frame& frame)
{
    Cursor cursor(frame);
    AttachRequest request;
    request.fid = cursor.read32();
    request.afid = cursor.read32();
    request.uname = cursor.read_string();
    request.aname = cursor.read_string();
    return request;
}

uint32_t parse_tattach_fid(const Frame& frame)
{
    Cursor cursor(frame);
    return cursor.read32();
}

WalkRequest parse_twalk(const Frame& frame)
{
    Cursor cursor(frame);
    WalkRequest request;
    request.fid = cursor.read32();
    request.newfid = cursor.read32();
    uint16_t count = cursor.read16();
    for (uint16_t i = 0; i < count; ++i) {
        request.names.push_back(cursor.read_string());
    }
    return request;
}

uint16_t parse_rwalk_count(const Frame& frame, Qid* last, std::vector<Qid>* qids)
{
    Cursor cursor(frame);
    uint16_t count = cursor.read16();
    for (uint16_t i = 0; i < count; ++i) {
        Qid qid = cursor.read_qid();
        if (last) *last = qid;
        if (qids) qids->push_back(qid);
    }
    return count;
}

uint8_t parse_topen_mode(const Frame& frame, uint32_t& fid)
{
    Cursor cursor(frame);
    fid = cursor.read32();
    return cursor.read8();
}

std::string parse_tcreate_name(const Frame& frame, uint32_t& fid, uint8_t& mode)
{
    Cursor cursor(frame);
    fid = cursor.read32();
    auto name = cursor.read_string();
    cursor.read32(); // permissions
    mode = cursor.read8();
    return name;
}

uint32_t parse_single_fid_request(const Frame& frame)
{
    Cursor cursor(frame);
    return cursor.read32();
}

uint16_t parse_tflush_oldtag(const Frame& frame)
{
    Cursor cursor(frame);
    return cursor.read16();
}

ReadRequest parse_tread(const Frame& frame)
{
    Cursor cursor(frame);
    ReadRequest request;
    request.fid = cursor.read32();
    request.offset = cursor.read64();
    request.count = cursor.read32();
    return request;
}

ReadRequest parse_twrite_like(const Frame& frame)
{
    Cursor cursor(frame);
    ReadRequest request;
    request.fid = cursor.read32();
    request.offset = cursor.read64();
    request.count = cursor.read32();
    return request;
}

std::vector<unsigned char> parse_rread_data(const Frame& frame)
{
    Cursor cursor(frame);
    uint32_t count = cursor.read32();
    cursor.require(count);
    const unsigned char* start = frame.bytes.data() + cursor.pos();
    return std::vector<unsigned char>(start, start + count);
}

StatInfo parse_rstat(const Frame& frame)
{
    Cursor cursor(frame);
    uint16_t stat_count = cursor.read16();
    cursor.require(stat_count);

    cursor.read16(); // stat size
    return read_stat_fields(cursor);
}

bool DirectoryPage::parse()
{
    try {
        for (size_t pos = 0; pos < bytes.size();) {
            if (bytes.size() - pos < 2) return false;
            size_t size = 2u + read_le16(bytes.data() + pos);
            if (size > bytes.size() - pos) return false;
            Cursor entry(bytes, pos + 2, pos + size);
            auto stat = read_stat_fields(entry);
            auto name = entry.read_string();
            entry.skip_string(); // uid
            entry.skip_string(); // gid
            entry.skip_string(); // muid
            if (entry.pos() != pos + size) return false;
            if (!entries.emplace(std::move(name), ListedStat{stat, pos, size}).second) return false;
            pos += size;
        }
    } catch (const std::runtime_error&) {
        return false;
    }
    return true;
}

size_t DirectoryPage::prefix_end(size_t start, size_t count) const
{
    size_t limit = start + std::min(count, bytes.size() - start);
    size_t end = start;
    while (end < limit) {
        size_t size = 2u + read_le16(bytes.data() + end);
        if (size > limit - end) break;
        end += size;
    }
    return end;
}

const char* type_name(uint8_t type)
{
    switch (type) {
    case Tversion:
        return "Tversion";
    case Rversion:
        return "Rversion";
    case Tauth:
        return "Tauth";
    case Rauth:
        return "Rauth";
    case Tattach:
        return "Tattach";
    case Rattach:
        return "Rattach";
    case Rerror:
        return "Rerror";
    case Tflush:
        return "Tflush";
    case Rflush:
        return "Rflush";
    case Twalk:
        return "Twalk";
    case Rwalk:
        return "Rwalk";
    case Topen:
        return "Topen";
    case Ropen:
        return "Ropen";
    case Tcreate:
        return "Tcreate";
    case Rcreate:
        return "Rcreate";
    case Tread:
        return "Tread";
    case Rread:
        return "Rread";
    case Twrite:
        return "Twrite";
    case Rwrite:
        return "Rwrite";
    case Tclunk:
        return "Tclunk";
    case Rclunk:
        return "Rclunk";
    case Tremove:
        return "Tremove";
    case Rremove:
        return "Rremove";
    case Tstat:
        return "Tstat";
    case Rstat:
        return "Rstat";
    case Twstat:
        return "Twstat";
    case Rwstat:
        return "Rwstat";
    default:
        return "9P";
    }
}

bool same_qid(const Qid& a, const Qid& b)
{
    return a.path == b.path && a.version == b.version && a.type == b.type;
}

bool same_file_revision(const StatInfo& a, const StatInfo& b)
{
    return same_qid(a.qid, b.qid) && a.mode == b.mode && a.length == b.length && a.mtime == b.mtime;
}

// Browsing a directory can change its atime without changing cached access
// evidence. Compare every other byte of the 9P2000 stat records.
bool same_stat_records_except_atime(const std::vector<unsigned char>& prior, const unsigned char* wire, size_t size)
{
    constexpr size_t atime = 2 + 2 + 4 + 13 + 4;
    if (prior.size() != size) return false;
    for (size_t pos = 0; pos < size;) {
        if (size - pos < atime + 4) return false;
        size_t record = 2u + read_le16(wire + pos);
        if (record < atime + 4 || record > size - pos ||
            !std::equal(wire + pos, wire + pos + atime, prior.data() + pos) ||
            !std::equal(wire + pos + atime + 4, wire + pos + record, prior.data() + pos + atime + 4))
            return false;
        pos += record;
    }
    return true;
}

bool is_regular_flat_file(const StatInfo& stat)
{
    if ((stat.mode & kNonFlatModeMask) != 0) {
        return false;
    }
    if ((stat.qid.type & QTDIR) != 0) {
        return false;
    }
    return true;
}

} // namespace p9proxy::p9
