#pragma once

#include "p9.h"

#include <memory>
#include <optional>
#include <openssl/evp.h>

namespace p9proxy {

// A read-only virtual file on a separate 9P attachment. Its contents are
// SHA-256(directory QID followed by the exact exported child stat records).
inline constexpr p9::Qid stamp_file{0, 1, 0x5039444952535431ULL};
// v2 additionally guarantees that each exported directory record was
// resolved by the same lookup as a walk on this user and tree.
inline constexpr p9::Qid walk_checked_stamp{0, 2, stamp_file.path};
inline constexpr size_t stamp_size = 32;

// A separately attached read-only file contains one SHA-256 per MiB of
// the named revision, including a final short block.
inline constexpr p9::Qid block_stamp{0, 1, 0x5039464841534831ULL};
inline constexpr uint64_t kHashBlock = 1024 * 1024;
inline constexpr size_t kHashBatch = 16;
std::string file_revision(const StatInfo& stat);
std::string block_stamp_aname(const std::string& tree, const std::string& path, const StatInfo& stat);
void hash_extent(int fd, uint64_t offset, size_t length, std::vector<unsigned char>& buffer, unsigned char* digest);
std::vector<unsigned char> hash_blocks(int fd, uint64_t size, uint64_t first, size_t count);

std::string directory_stamp_aname(const std::string& tree, const std::string& path, bool walk_checked = false);
std::optional<std::string> stamp_path(const std::string& aname, p9::Qid& file, std::string& revision);

class DirectoryDigest {
public:
    explicit DirectoryDigest(const p9::Qid& qid);
    void add(const std::vector<unsigned char>& wire);
    std::vector<unsigned char> finish();
private:
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx_{EVP_MD_CTX_new(), EVP_MD_CTX_free};
};

} // namespace p9proxy
