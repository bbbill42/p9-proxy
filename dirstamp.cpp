#include "dirstamp.h"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <stdexcept>
#include <unistd.h>

namespace p9proxy {

namespace {
constexpr char stamp_tree[] = "p9-proxy.dir-stamp.v1:";
constexpr char checked_tree[] = "p9-proxy.dir-stamp.v2:";
constexpr char hashes_tree[] = "p9-proxy.file-sha256.v1:";
}

std::string directory_stamp_aname(const std::string& tree, const std::string& path, bool walk_checked)
{
    return (walk_checked ? checked_tree : stamp_tree) + std::to_string(tree.size()) + ":" + tree + path;
}

std::string file_revision(const StatInfo& stat)
{
    return std::to_string(stat.qid.path) + "." + std::to_string(stat.qid.version) + "." +
           std::to_string(stat.mode) + "." + std::to_string(stat.mtime) + "." + std::to_string(stat.length);
}

std::string block_stamp_aname(const std::string& tree, const std::string& path, const StatInfo& stat)
{
    return hashes_tree + std::to_string(tree.size()) + ":" + tree + file_revision(stat) + ":" + path;
}

std::optional<std::string> stamp_path(const std::string& aname, p9::Qid& file, std::string& revision)
{
    size_t prefix_size = sizeof(stamp_tree) - 1;
    static_assert(sizeof(stamp_tree) == sizeof(checked_tree));
    if (aname.compare(0, prefix_size, checked_tree) == 0) file = walk_checked_stamp;
    else if (aname.compare(0, prefix_size, stamp_tree) == 0) file = stamp_file;
    else if (aname.compare(0, sizeof(hashes_tree) - 1, hashes_tree) == 0) {
        file = block_stamp;
        prefix_size = sizeof(hashes_tree) - 1;
    } else return {};
    // Tree names may contain the separator. Standalone maps all ordinary
    // tree names to its configured root.
    const char* first = aname.data() + prefix_size;
    const char* end = aname.data() + aname.size();
    size_t tree_size = 0;
    auto len = std::from_chars(first, end, tree_size);
    if (len.ec != std::errc{} || len.ptr == end || *len.ptr != ':' || tree_size > size_t(end - len.ptr - 1))
        throw std::runtime_error("invalid directory stamp tree");
    first = len.ptr + 1 + tree_size;
    if (p9::same_qid(file, block_stamp)) {
        auto separator = std::find(first, end, ':');
        if (separator == first || separator == end || separator + 1 == end)
            throw std::runtime_error("invalid block checksum path");
        revision.assign(first, separator);
        first = separator + 1;
    }
    return std::string(first, end);
}

void hash_extent(int fd, uint64_t offset, size_t length, std::vector<unsigned char>& data, unsigned char* digest)
{
    if (!length || length > kHashBlock) throw std::runtime_error("invalid checksum block");
    if (data.size() < length) data.resize(length);
    for (size_t pos = 0; pos < length;) {
        auto got = pread(fd, data.data() + pos, length - pos, offset + pos);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) throw std::runtime_error("short read during block verification");
        pos += got;
    }
    if (!EVP_Digest(data.data(), length, digest, nullptr, EVP_sha256(), nullptr))
        throw std::runtime_error("block checksum failed");
}

std::vector<unsigned char> hash_blocks(int fd, uint64_t size, uint64_t first, size_t count)
{
    const uint64_t blocks = size / kHashBlock + (size % kHashBlock != 0);
    if (first > blocks || count > blocks - first || count > kHashBatch)
        throw std::runtime_error("invalid checksum range");
    std::vector<unsigned char> data(std::min(kHashBlock, size)), result(count * stamp_size);
    for (size_t i = 0; i < count; ++i) {
        uint64_t offset = (first + i) * kHashBlock;
        size_t length = std::min(kHashBlock, size - offset);
        hash_extent(fd, offset, length, data, result.data() + i * stamp_size);
    }
    return result;
}

DirectoryDigest::DirectoryDigest(const p9::Qid& qid)
{
    // Hash the same 13 little-endian QID bytes that appear on the wire.
    auto encoded = p9::make_rattach(0, qid);
    if (!ctx_ || !EVP_DigestInit_ex(ctx_.get(), EVP_sha256(), nullptr) ||
        !EVP_DigestUpdate(ctx_.get(), encoded.bytes.data() + 7, 13))
        throw std::runtime_error("directory digest initialization failed");
}

void DirectoryDigest::add(const std::vector<unsigned char>& wire)
{
    if (!wire.empty() && !EVP_DigestUpdate(ctx_.get(), wire.data(), wire.size()))
        throw std::runtime_error("directory digest update failed");
}

std::vector<unsigned char> DirectoryDigest::finish()
{
    std::vector<unsigned char> digest(stamp_size);
    unsigned size = 0;
    if (!EVP_DigestFinal_ex(ctx_.get(), digest.data(), &size) || size != digest.size())
        throw std::runtime_error("directory digest finalization failed");
    return digest;
}

} // namespace p9proxy
