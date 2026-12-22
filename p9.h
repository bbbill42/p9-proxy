#ifndef P9_PROXY_P9_H
#define P9_PROXY_P9_H

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace p9proxy::p9 {

constexpr uint16_t kNoTag = 0xffff;

constexpr uint8_t Tversion = 100;
constexpr uint8_t Rversion = 101;
constexpr uint8_t Tauth = 102;
constexpr uint8_t Rauth = 103;
constexpr uint8_t Tattach = 104;
constexpr uint8_t Rattach = 105;
constexpr uint8_t Rerror = 107;
constexpr uint8_t Tflush = 108;
constexpr uint8_t Rflush = 109;
constexpr uint8_t Twalk = 110;
constexpr uint8_t Rwalk = 111;
constexpr uint8_t Topen = 112;
constexpr uint8_t Ropen = 113;
constexpr uint8_t Tcreate = 114;
constexpr uint8_t Rcreate = 115;
constexpr uint8_t Tread = 116;
constexpr uint8_t Rread = 117;
constexpr uint8_t Twrite = 118;
constexpr uint8_t Rwrite = 119;
constexpr uint8_t Tclunk = 120;
constexpr uint8_t Rclunk = 121;
constexpr uint8_t Tremove = 122;
constexpr uint8_t Rremove = 123;
constexpr uint8_t Tstat = 124;
constexpr uint8_t Rstat = 125;
constexpr uint8_t Twstat = 126;
constexpr uint8_t Rwstat = 127;

constexpr uint32_t DMDIR = 0x80000000U;
constexpr uint32_t DMAPPEND = 0x40000000U;
constexpr uint32_t DMEXCL = 0x20000000U;
constexpr uint32_t DMMOUNT = 0x10000000U;
constexpr uint32_t DMAUTH = 0x08000000U;
constexpr uint32_t DMTMP = 0x04000000U;
constexpr uint32_t DMSYMLINK = 0x02000000U;
constexpr uint32_t DMDEVICE = 0x00800000U;
constexpr uint32_t DMNAMEDPIPE = 0x00200000U;
constexpr uint32_t DMSOCKET = 0x00100000U;
constexpr uint8_t QTDIR = 0x80;

enum class ReadStatus {
    Ok,
    Eof,
    Error,
};

struct Frame {
    std::vector<unsigned char> bytes;
    uint8_t type = 0;
    uint16_t tag = 0;
};

struct Qid {
    uint8_t type = 0;
    uint32_t version = 0;
    uint64_t path = 0;
};

struct StatInfo {
    Qid qid;
    uint32_t mode = 0;
    uint32_t mtime = 0;
    uint64_t length = 0;
};

struct ListedStat {
    StatInfo stat;
    std::size_t offset, size;
};

// One standard directory Rread. Offsets refer to complete wire-format stats.
struct DirectoryPage {
    std::vector<unsigned char> bytes;
    std::unordered_map<std::string, ListedStat> entries;
    bool parse();
    std::size_t prefix_end(std::size_t start, std::size_t count) const;
};

struct StatEntry {
    uint16_t type = 0;
    uint32_t dev = 0;
    Qid qid;
    uint32_t mode = 0;
    uint32_t atime = 0;
    uint32_t mtime = 0;
    uint64_t length = 0;
    std::string name;
    std::string uid;
    std::string gid;
    std::string muid;
};

struct VersionRequest {
    uint32_t msize = 0;
    std::string version;
};

struct AttachRequest {
    uint32_t fid = 0;
    uint32_t afid = 0;
    std::string uname;
    std::string aname;
};

struct ReadRequest {
    uint32_t fid = 0;
    uint64_t offset = 0;
    uint32_t count = 0;
};

struct WalkRequest {
    uint32_t fid = 0;
    uint32_t newfid = 0;
    std::vector<std::string> names;
};

uint16_t read_le16(const unsigned char* data);
uint32_t read_le32(const unsigned char* data);
uint64_t read_le64(const unsigned char* data);

Frame make_frame(uint8_t type,
                 uint16_t tag,
                 const std::vector<unsigned char>& payload);
Frame retag_frame(Frame frame, uint16_t tag);
Frame make_rversion(uint16_t tag, uint32_t msize, const std::string& version);
Frame make_rerror(uint16_t tag, const std::string& error);
Frame make_rattach(uint16_t tag, const Qid& qid);
Frame make_rwalk(uint16_t tag, const std::vector<Qid>& qids);
Frame make_open_reply(uint8_t type, uint16_t tag, const Qid& qid, uint32_t iounit);
Frame make_ropen(uint16_t tag, const Qid& qid, uint32_t iounit);
Frame make_tversion(uint32_t msize, const std::string& version);
Frame make_tattach(uint16_t tag, uint32_t fid, const AttachRequest& attach);
Frame make_twalk(uint16_t tag, uint32_t fid, uint32_t newfid,
                 const std::vector<std::string>& names);
Frame make_topen(uint16_t tag, uint32_t fid, uint8_t mode);
Qid parse_response_qid(const Frame& frame);
uint32_t parse_iounit(const Frame& frame);
Frame make_tclunk(uint16_t tag, uint32_t fid);
Frame make_tstat(uint16_t tag, uint32_t fid);
Frame make_tread(uint16_t tag, uint32_t fid, uint64_t offset, uint32_t count);
Frame make_rread(uint16_t tag, const std::vector<unsigned char>& data);
Frame make_rread(uint16_t tag, const unsigned char* data, std::size_t count);
Frame make_rclunk(uint16_t tag);
Frame make_tflush(uint16_t tag, uint16_t oldtag);
Frame make_rflush(uint16_t tag);
Frame make_rstat(uint16_t tag, const std::vector<unsigned char>& stat);
std::vector<unsigned char> make_stat(const StatEntry& stat);

using ReadProgress = std::atomic<std::chrono::steady_clock::time_point>;

ReadStatus read_frame(int fd,
                      std::size_t max_frame_size,
                      Frame& frame,
                      std::string& error,
                      ReadProgress* progress = nullptr);
bool write_all(int fd, const unsigned char* data, std::size_t length);
void set_tcp_nodelay(int fd);

VersionRequest parse_tversion(const Frame& frame);
uint32_t parse_rversion_msize(const Frame& frame);
AttachRequest parse_tattach(const Frame& frame);
uint32_t parse_tattach_fid(const Frame& frame);
WalkRequest parse_twalk(const Frame& frame);
uint16_t parse_rwalk_count(const Frame& frame, Qid* last = nullptr, std::vector<Qid>* qids = nullptr);
uint8_t parse_topen_mode(const Frame& frame, uint32_t& fid);
std::string parse_tcreate_name(const Frame& frame, uint32_t& fid, uint8_t& mode);
uint32_t parse_single_fid_request(const Frame& frame);
uint16_t parse_tflush_oldtag(const Frame& frame);
ReadRequest parse_tread(const Frame& frame);
ReadRequest parse_twrite_like(const Frame& frame);
std::vector<unsigned char> parse_rread_data(const Frame& frame);
StatInfo parse_rstat(const Frame& frame);

const char* type_name(uint8_t type);
bool same_qid(const Qid& a, const Qid& b);
bool same_file_revision(const StatInfo& a, const StatInfo& b);
bool same_stat_records_except_atime(const std::vector<unsigned char>& prior, const unsigned char* wire, size_t size);
bool is_regular_flat_file(const StatInfo& stat);

} // namespace p9proxy::p9

namespace p9proxy {
using p9::Frame;
using p9::Qid;
using p9::ReadRequest;
using p9::ReadStatus;
using p9::StatEntry;
using p9::StatInfo;
using p9::WalkRequest;
using p9::is_regular_flat_file;
} // namespace p9proxy

#endif
