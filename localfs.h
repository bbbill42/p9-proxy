#ifndef P9_PROXY_LOCALFS_H
#define P9_PROXY_LOCALFS_H

#include "cache.h"

#include <cstddef>
#include <memory>
#include <string>
#include <vector>

namespace p9proxy {

class LocalFilesystemServer {
public:
    explicit LocalFilesystemServer(const std::vector<std::string>& exports);
    ~LocalFilesystemServer();

    LocalFilesystemServer(const LocalFilesystemServer&) = delete;
    LocalFilesystemServer& operator=(const LocalFilesystemServer&) = delete;

    const std::string& description() const;

    void serve_connection(int client_fd,
                          std::size_t max_frame_size,
                          ProxyServer& server,
                          bool verbose,
                          const std::string& peer);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace p9proxy

#endif
