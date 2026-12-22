# p9-proxy

9P proxy with optional read-through caching. Clients connect over TCP or a
Unix domain socket. Each proxied client gets an
authoritative upstream connection. In split-read mode ordinary file reads can
use additional upstream connections while metadata and control requests
continue on the original connection.

With `--standalone`, it serves one or more local directories as a single
read-only 9P tree. Use `--root` for the client root and `--export` for named
directories under it.

Without `--standalone`, `--root` adds a read-through cache for normal flat
files. By default the proxy records verified byte ranges and the last upstream
validation in `.p9-proxy-meta/index.sqlite`. You can also use a dedicated
[MySQL or PostgreSQL database](#cache-database). The same index stores directory listings,
complete wire-format stats and successful pathname lookups. Incomplete downloads live in a hidden
`.p9-proxy-partials/` directory beside their destination. The normal filename
appears once the ranges cover the whole file.

Build with a C++17 compiler, SQLite 3.35 or newer, OpenSSL libcrypto and
GNU Readline (Debian packages `libsqlite3-dev`, `libssl-dev` and
`libreadline-dev`).

```sh
make
```

On FreeBSD 14 or later, use the base compiler and libcrypto and install
the SQLite and Readline packages before building with base `make`.
Standalone mode on FreeBSD uses descriptor-relative filesystem calls
without mounting procfs.

```sh
pkg install sqlite3 readline
make
```

### Cache database

SQLite is always built in. Existing invocations and cache roots continue to
use SQLite with WAL, including when the server clients are installed.
`make` detects optional clients with `pkg-config` using `libpq` for PostgreSQL
and `libmariadb` or `mysqlclient` for MySQL. On Debian the extra build packages
are `pkg-config`, `libpq-dev` and `libmariadb-dev`. To choose explicitly, use
one of the following builds.

```sh
make DB_DRIVERS=sqlite
make DB_DRIVERS=mysql
make DB_DRIVERS=postgres
make DB_DRIVERS="mysql postgres"
```

For a server index, provision an empty, dedicated database and a fresh cache
root. The proxy creates the schema on first use. Give its account permission
to create tables, indexes and temporary tables and to read and modify the
index, including PostgreSQL sequences in the `public` schema. The database
stores metadata, byte ranges, hashes and outstanding writes. File contents,
partials and file locks stay under `--root`.

These examples use local Unix sockets. Pick one for each cache root.

```sh
export P9_PROXY_DB_USER=p9proxy
export P9_PROXY_DB_NAME=p9_cache

P9_PROXY_DB_SOCKET=/run/postgresql \
  ./p9-proxy -p 1564 --root /var/cache/p9-pg --db postgres target-host:564

P9_PROXY_DB_SOCKET=/run/mysqld/mysqld.sock \
  ./p9-proxy -p 1564 --root /var/cache/p9-my --db mysql target-host:564
```

* `P9_PROXY_DB_NAME` is required for server backends. Supply
  `P9_PROXY_DB_USER` and, if necessary, `P9_PROXY_DB_PASSWORD` through the
  environment. PostgreSQL uses libpq defaults for omitted connection fields.
* Set `P9_PROXY_DB_SOCKET` to a PostgreSQL socket directory or a MySQL socket
  file. For TCP, use `P9_PROXY_DB_HOST` and optionally `P9_PROXY_DB_PORT`
  (1–65535). PostgreSQL also accepts a port with a socket directory.
  Use a protected connection. A distant database adds round trips to reads,
  directory updates and each write that needs durable invalidation.
* Use one proxy and one writable primary per cache database. The proxy holds
  a session lock on the database and pairs it with the root through
  `.p9-proxy-meta/index.owner`. Keep that file and use the same pair on restart.
  The reader uses a separate repeatable-read session. Avoid read replicas
  and transaction pooling. Restart the proxy after a lost database session.
* There is no in-place backend migration or automatic fallback. Resolve any
  outstanding writes before retiring a cache. A mismatched root, missing
  driver or failed database connection stops startup before listening.
  Server backends require `--root` in caching proxy mode. Check `db_backend`
  in `stats` or `db=` in the startup banner.
* MySQL uses InnoDB with binary scope and export keys up to 768 bytes each
  and paths up to 1,792 bytes. PostgreSQL uses binary keys subject to its
  B-tree index entry size limit. Allow for the largest directory listing
  when configuring server packet sizes.

### Tests and benchmarks

```sh
make test
```

The tests are loopback integration tests. They start the proxy plus a tiny
mock 9P target where needed, then speak 9P over TCP. Tests that use Linux
filesystem fault-injection shims run only on Linux.

The regular suite needs no database service. To include the server cases,
use disposable test servers with accounts allowed to create and drop test
databases. Each case generates a unique database name and removes it on exit.

```sh
P9_TEST_DB_BACKENDS=mysql,postgres \
P9_TEST_MYSQL_SOCKET=/run/mysqld/mysqld.sock P9_TEST_MYSQL_USER=p9test \
P9_TEST_POSTGRES_SOCKET=/run/postgresql P9_TEST_POSTGRES_USER=p9test \
  make test
```

Select either backend alone with `P9_TEST_DB_BACKENDS=mysql` or
`P9_TEST_DB_BACKENDS=postgres`. Each accepts per-server overrides for
`HOST`, `PORT`, `SOCKET`, `USER` and `PASSWORD` in place of the corresponding
`P9_PROXY_DB_*` value. Set `P9_TEST_MYSQL` or `P9_TEST_PSQL` to override the
`mysql` and `psql` client executables.

The benchmark times directory scans, detailed listings, parallel directory
streams, and cold and warm small-file reads. The mock server delays each reply
by **150 ms** by default. Its delay overlaps across outstanding requests,
including requests on the same connection. Each result shows elapsed time and
upstream walk, open, read, stat and clunk counts.

```sh
python3 tests/bench_directory.py --files 96 --depth 4
python3 tests/bench_directory.py --files 96 --depth 4 --pipeline-control
python3 tests/bench_directory.py --tree-only --files 512 --depth 1 --msize 8192
python3 tests/bench_directory.py --listing-only --files 512 --msize 131096
python3 tests/bench_directory.py --listing-only --files 512 --msize 131096 --metadata-depth 32
python3 tests/bench_directory.py --navigation-only --files 96
python3 tests/bench_directory.py --refresh-only --files 96
python3 tests/bench_directory.py --details-only --files 128 --latency-ms 150
python3 tests/bench_browse.py --dirs 24 --depth 16 --cache-delay-ms 10
python3 tests/bench_browse.py --dirs 65 --files 0 --depth 8 --age-seconds 360 --no-stream
python3 tests/bench_browse.py --names-first --dirs 0 --files 10 --depth 1 --age-seconds 3600 --no-stream
python3 tests/bench_browse.py --dirs 12 --files 0 --children 150 --child-details --missing-per-dir 14 --depth 1 --age-seconds 3600 --no-stream
python3 tests/bench_bulk.py --mib 8 --latency-ms 150
python3 tests/bench_bulk.py --standalone --mib 32 --msize 8192 --latency-ms 150
python3 tests/bench_bulk.py --standalone --pv --mib 16 --msize 8192 --latency-ms 150
python3 tests/bench_bulk.py --standalone --mib 128 --msize 131072 --data-connections 1
python3 tests/bench_bulk.py --standalone --mib 128 --msize 131072 --data-connections 4
python3 tests/bench_bulk.py --standalone --mib 64 --msize 131072 --latency-ms 150 --session-depth 16
```

The first run overlaps file reads. The second also overlaps walks, opens,
stats and clunks across four independent files, preserving the order required
for each fid. Use `--depth 1` for sequential access or `--proxy /path/to/binary`
to compare builds. `--latency-ms` overrides the reply delay.
`--msize` sets the mock client's offer. The default is 8192 bytes for the
flat listing and 512 bytes for the directory stream stress test.
Use `--metadata-readahead 0` to measure demand-only directory reads and walks.
`--listing-only` opens, enumerates and closes the same directory twice with
serial requests. It also times four stats of the directory fid. On a fresh
attachment it then times two detailed listings. Each visits one child at a time
with a walk, stat and clunk. The mock client fills its directory buffer across
short reads as Linux does.
`--metadata-depth` changes how much work the proxy overlaps while the client
remains sequential. [Linux 9P client](https://github.com/torvalds/linux/blob/v6.12/net/9p/client.c#L1443-L1459)

`--navigation-only` visits folder A, then B, then A again, with fresh directory
fids. The bulk benchmark verifies the downloaded bytes and times a cold fill,
two consecutive warm reopens and 192 small random seeks. It reports the slowest request and
the number of upstream reads and stats. With `--standalone`, the client and
proxy are local and only replies from the real standalone server incur the
configured latency. For the second half of the transfer it reports throughput,
the longest read and the number of reads that took over 25 ms. This separates
recurring stalls from connection setup. It also reports MiB received on each
socket and whether the proxy published
the completed file. Use `--bytes N` to test an exact length, including a short
final block. Set `--data-connections` and `--pipeline-depth` to compare
socket counts and per-socket concurrency. Pass
`--standalone /path/to/origin-binary` to benchmark different builds at the
two ends.

`--pv` replays the Linux 9P requests seen with a single `pv` reader. It
lists the directory, looks up the file, clones its fid, opens the clone and
stats the original before reading sequentially. At the default 8,192-byte
message size the client requests 8,168 bytes at a time. The first data and
first MiB timings start at the clone (at the file walk without `--pv`).
Throughput measures the read loop alone. The benchmark uses a 9P client
directly and needs neither a kernel mount nor the `pv` executable.

`--session-depth N` adds two checks against the same populated cache. The
first reconnects the client. The second restarts the caching proxy while
keeping the origin and cache root unchanged. Each session compares the first
open with a reopen, keeping up to N client reads in flight and checking every
reply against its requested offset. The output separates connection setup,
walk and open, first data reply and transfer rate. Compare upstream bytes
with bytes read from the cache file to spot repeated local reads.

`--refresh-only` restarts the proxy against its existing SQLite cache, changes
one file on the target, and times both the first listing and the appearance of
the change. The directory QID stays constant throughout the benchmark.

`--details-only` runs a real standalone server and a local client and proxy.
Only replies from standalone to the proxy incur the configured delay. Before
listing the folder it times a walk, stat and clunk of one file, then repeats
that lookup. The two rows show the cold lookup cost and the cost of reusing
the result. It then times listing names, repeating the listing, and completing
a filename prefix with sequential attribute requests for the matches. It
also times fetching every
attribute through the directory fid and from the mount root. It restarts both
processes with the same export and SQLite cache, first with fresh observations and again after aging them
past expiry. Finally it times lookups through the original directory fid after
adding a sibling and refreshing the listing.

### Browsing while streaming

`bench_browse.py` models a file manager on one 9P connection. Each visit walks
to the current folder with fresh fids, reads its listing, then queues the
folders first. Workers fetch each entry's attributes and enumerate every
immediate subfolder. It checks the names and QIDs and reports time to the
current listing, first and last child listings, and completion including
clunks. The control counts include capability discovery. The separate
`other` counts show background scans and bulk traffic during each visit.
Background work can continue into subsequent visits.

For a serial preview workload use `--depth 1`, `--missing-per-dir N` and
`--child-details`. The synthetic client checks N absent names in each
subfolder, then walks and stats every child. The child times include those
operations. The benchmark reports how many missing names and child stats
the proxy answered directly from listings.

The synthetic run uses a temporary standalone server behind a 150 ms reply
delay. It measures a cold visit, repeat visits, a caching proxy restart with
the same SQLite index, and visits during a sequential read on another fid.
The reader gets a 4 MiB head start. `--depth` sets client concurrency and
`--metadata-depth` sets proxy prefetch concurrency. Both default to eight.
`--cache-delay-ms` adds a delay to each mirror file lock on Linux to model
slow storage. It defaults to zero. Use `--no-stream` for just browsing.
`--age-seconds 360` backdates observations, successful opens and walks in
the disposable SQLite index. It times a revisit on the same attachment, an
immediate repeat, and a new attachment after restart with the same aged
index. The server tree stays unchanged. This simulates expiry of the index
without advancing the system clock or sleeping between runs.
`--names-first` lists the folder on the first visit and defers the first
individual child lookups until after the index has aged. Use `--dirs 0`
to isolate file details from subfolder listings.

To measure the kernel client too, point the benchmark at a mounted directory.
It reads all immediate subfolders, skips child symlinks and leaves caches
intact. The optional stream reads a regular file during the last set of visits.
Use a large file on the same mount so it lasts through the measurements.

```sh
python3 tests/bench_browse.py --mount /path/to/folder --depth 16
python3 tests/bench_browse.py --mount /path/to/folder --stream-file /path/to/large-file
```

On an existing Linux mount, `bench_directory.py` can enumerate names and time
one `lstat` per name with one or more workers. Both phases report their own
elapsed time. Run the two worker counts in both orders to see the effect of
warming the mount and proxy caches.

```sh
python3 tests/bench_directory.py --mount /path/to/mount --files 96 --depth 1
python3 tests/bench_directory.py --mount /path/to/mount --files 96 --depth 4
python3 tests/bench_directory.py --mount /path/to/mount --listing-only
```

The last command times two complete `ls -1` runs followed by two `ls -ln`
runs, all with color disabled. Use it on the same directory through 9P and
NFS to compare name enumeration and per-file attributes.

### Concurrent large directory visits

```sh
python3 tests/bench_concurrent_dirs.py --directories 4 --entries 4096 --latency-ms 150
python3 tests/bench_concurrent_dirs.py --age-seconds 3600 --wal-hold-ms 1500
```

This benchmark compares each directory in isolation, all directories on one
9P connection, and all directories on separate connections to the same proxy.
Each case starts with a fresh temporary SQLite index, then repeats the same
visits. Half the visits interleave file walks and stats with enumeration.
The relay forwards new requests while delaying replies, so it preserves
pipelining on each connection.

The report shows time to the first names, EOF and completion with clunks,
plus first-name and completion times relative to the same isolated visit.
Upstream counts include background work issued during the measured window.
`--age-seconds` adds a pass after backdating the disposable index. The cache
open count shows whether the proxy replayed a listing in each pass.
`--wal-hold-ms` adds a shared-connection revisit while a separate SQLite
transaction holds up the proxy's cache writer. It prints the holder from
`list active` and compares the visit with the isolated repeat.

### Directory stamp backlog

```sh
python3 tests/bench_stamp_queue.py --unrelated 0
python3 tests/bench_stamp_queue.py --unrelated 100000
```

The benchmark collects 48 matching directory stamps behind a temporary
SQLite write lock, then releases it and issues an uncached file stat. It
reports the time to commit all stamps and the time to return the stat,
both measured from lock release. The simulated upstream delay is 150 ms.
Vary `--unrelated` to check whether other files in the same cache scope
slow down these operations. The benchmark verifies that the proxy renews
the listed files and leaves the unrelated rows alone. It uses a disposable
cache under `TMPDIR` and accepts `--proxy` to compare builds.

Source layout:

```text
p9.h/.cpp        9P message constants, frame IO, and protocol parsers/builders
cache.h/.cpp     cache index, sparse file ranges, expiry and invalidation
db.h/.cpp        database connections, statements, transactions and SQLite
db-schema.cpp    schema setup, SQLite upgrades and server database ownership
db-mysql.cpp     optional MySQL or MariaDB client
db-postgres.cpp  optional PostgreSQL client
bulk.h/.cpp      independent upstream sessions and pipelined tagged reads
localfs.h/.cpp   standalone read-only local filesystem server
console.h/.cpp   Readline, command completion, active jobs and request tracing
p9-proxy.cpp     listener, connection/session state, command loop
```

Run:

```sh
./p9-proxy -p 1564 target-host:564
```

If the target is omitted, it defaults to `localhost:564`.

Standalone local server:

```sh
./p9-proxy -p 1564 --standalone --root /srv/export
```

In standalone mode, `--root /srv/export` is shorthand for
`--export /:/srv/export`. Repeat `--export name:path` to mount other directories
at `/name` in the same client tree. For example, this serves the contents of
`/srv/export` at `/`, plus `/media` and `/archive` from separate filesystems.

```sh
./p9-proxy -p 1564 --standalone --export /:/srv/export \
    --export media:/mnt/media --export archive:/mnt/archive
```

Omit the root export to list only the named exports at `/`. A named export
takes precedence over a same-named entry in the backing root. Each name
must be unique and be a single directory name, except for the special name
`/`. Only the first colon separates the name from the local path.

Walking `..` from a named export returns to the client root. Symlinks are
resolved within their own export. The server rejects writes, creates, removes
and metadata updates. It checks directory read access at open and builds a
directory snapshot on the first nonempty read.

The proxy needs no export configuration. It caches files by their client
paths, such as `media/movie.mkv`. Changing the export mapping changes the
root QID used to identify the tree in the cache. In proxy mode, `--root`
still selects the cache directory and `--export` is rejected.

Read-through cache:

```sh
./p9-proxy -p 1564 --root /var/cache/p9 --readahead 64mb target-host:564
```

For a mount on the same host, select `--unix` in place of `-p`. For example,
on Linux with an existing mount point, use the v9fs Unix transport.
[Linux v9fs documentation](https://docs.kernel.org/filesystems/9p.html)

```sh
./p9-proxy --unix "$XDG_RUNTIME_DIR/p9-proxy.sock" --root /var/cache/p9 target-host:564
sudo mount -t 9p -o trans=unix,uname="$USER",access=any,version=9p2000 "$XDG_RUNTIME_DIR/p9-proxy.sock" /mnt/p9
```

The socket also works with `--standalone`. The listener creates an owner-only
socket and removes its pathname on console `quit`. If the process exits
abruptly, remove the stale socket before restarting. Binding fails when the
path already exists. Proxy upstream connections still use TCP.

### Connections and pipelining

In proxy mode the original connection handles authentication, attach, walk,
open, stat, and mutations. A lazy pool handles bulk reads for regular files
opened for reading, including cache misses when `--root` is set. Each bulk
connection negotiates standard `9P2000`, attaches with the same user and
tree, walks the path, and opens its own fid.
The proxy checks the root and file QIDs against the authoritative session.
Directory reads, special-file reads, authenticated attaches using an afid, and
reads that cannot be reopened safely use their original fid. Other dialects
pass through on the original connection. All these paths accept pipelined
client requests.

Each direction of the control connection has an ordered output queue.
A short send starts a worker so that a blocked upload can still receive
earlier replies. At 4 MiB or 1,024 queued chunks the corresponding socket
reader waits for space. One large frame can take the queue past that mark.
The proxy closes the connection if independent completions exhaust the
remaining capacity or a blocking send makes no progress for 30 seconds.

```sh
./p9-proxy -p 1564 --root /var/cache/p9 --data-connections 4 --pipeline-depth 4 target-host:564
```

* `--data-connections N` sets the maximum bulk connections per client.
  The default is **four** in addition to the control connection. The proxy
  opens them as the workload grows. Use `--data-connections 1` to keep all
  file reads on one bulk connection.
* `--pipeline-depth N` allows up to N concurrent reads per bulk
  connection. The default is four. The product of the two settings may be up
  to 64. If only the depth is specified, the proxy reduces the default socket
  count as needed to stay within that limit. Walks and opens for different
  files can overlap on one connection.
  Readers of the same open file share its setup. Independent reads can
  complete out of order. Each connection accounts for its own tags and fids.
* `--reuse-connections` keeps bulk connections warm across requests and
  clunks retired fids. This is the default. `--no-reuse-connections` closes
  each bulk connection when its outstanding work drains.
* Without a cache root, reads still use the bulk pool. The proxy checks the
  file type on the first read and returns the bytes from the open upstream fid.
  File-data readahead and post-fill validation apply to disk caching.
* `--data-connections 0` selects transparent single-connection forwarding per
  client and disables disk caching. Client requests can still be pipelined.

Each client reply fits its requested count and each upstream read respects the
negotiated frame size and iounit.
File-data read-ahead grows to twice the bytes read sequentially on each open
fid, up to **64 MiB ahead** by default. After the client reads 1 MiB, the
proxy targets the next 2 MiB. After 2 MiB it targets the next 4 MiB. From
32 MiB onward it targets the next 64 MiB, stopping at EOF. Cache hits count
toward the run. A seek or a new open starts the count over.

With a standalone origin and connection reuse enabled, the proxy can
negotiate its first bulk connection while the control connection verifies
and opens a cached pathname. It skips this handshake for files already in
the byte cache index. Once a large file is being read sequentially, idle
sockets can walk and open it while the first socket is transferring data.
Preparing a socket does not fetch any file bytes or enlarge the read-ahead
window. Small windows can refill before a full 1 MiB block accumulates.

Each bulk connection negotiates its own message size and uses the iounit from
its own open. A small client read can fill a larger cache range while the
client reply still fits the mount. For a single sequential download the proxy
splits the read-ahead window into disjoint batches. Each free socket takes
the next batch, skipping verified ranges. Faster sockets can take more work
while another batch is still pending.

With the defaults and a sufficiently large gap, four sockets can each pipeline
three roughly 1 MiB reads, leaving one slot per socket for foreground demand.
As each reply arrives, even out of order, the next batch can reuse that read
slot. Up to two batches per socket share the same limit, so fetching can
overlap the previous batch's revision check. At depth one the
proxy keeps one batch per socket. A short final block can go out as soon as
a slot is free.

Each socket checks the revision on its own open fid. A confirmed standalone
server processes file reads and their revision checks in wire order. With a read unit of at least 1 MiB,
the proxy queues a `Tstat` behind each read in the batch and keeps issuing
reads. If a client catches up, the proxy queues the checked prefix for
writing and can serve it from memory while later replies are still in
flight. This also works when the client arrives after the check. Without a
waiting reader, the worker queues the whole batch after verification.
Smaller read units share a final check. On other 9P
servers the proxy waits for all read replies before issuing that check.
Every published range requires a matching revision.

If a reader waits a second for a range, the proxy checks its socket once
per second. If the socket has received no bytes for at least a second and
an idle peer already has the file open, the proxy can retire the stalled
socket and retry its outstanding batches. Partial frames count as progress.
This early retry only applies to first-attempt read-ahead for the same
file, with no foreground work on that socket. The normal ten-second RPC
timeout and one-retry limit still apply.
If a secondary walk finds a replacement at the same path, the proxy retires
the old lookup and continues serving the original open file through its
original fid.
Closing the fid cancels its remaining speculative work. Set the maximum with
`--readahead SIZE` at startup or `set readahead SIZE` at the console. A
maximum of zero selects demand-only reads.

Concurrent streams keep separate read-ahead windows and take turns reserving
chunks. Readers of the same cached file can join an in-flight chunk, even
when they opened separate fids on the same connection.

Local reads have a separate worker. A seek into a verified range can complete
while upstream reads are outstanding. A read crossing into a hole can return
the cached prefix immediately, and the client can continue at the first
missing byte. The open fid reuses its metadata until its original deadline.

The proxy owns writes to its cache root. Other programs can read published
files. On the first local read of a completely verified file with a versioned
QID, each open fid checks its indexed generation, full coverage, device, inode,
size and change time, then retains a shared-locked descriptor. Published
files skip the proxy's internal lock for fills and moves. Sequential reads
through that fid grow the next local buffer to twice the bytes read so far,
up to 8 MiB and bounded by `--readahead`. Each client connection keeps
buffers for up to four active fids. A seek starts the sequential count
over and can read directly from the same descriptor.
Closing the fid releases it. A write, revision change or invalidation revokes
the file's handles and buffered bytes across client connections.

For a partial download, the fid keeps a descriptor and the bounds of one
verified range. After checking the file, the proxy releases its shared lock.
A read within that range can continue while the proxy writes or syncs other
parts of the same file. A read outside the range checks the index again
and reuses the descriptor if the same inode is still pinned. Sequential
reads grow the same buffer as a complete file, up to 8 MiB, and stop at
the first hole. Files that need block checks after a move retain a 1 MiB
limit on speculative reads.
Each writer rechecks coverage under the write lock and writes only the
remaining holes, even if two requests overlapped on the wire.
Queued reads check the buffer again when they reach the disk worker. A
single fill can therefore serve several outstanding client requests.

On NFS the change time of a private staging file can advance after the writer
closes. During a download, the proxy recognizes its own committed partial
files by the current process's writer ID, file generation, device, inode,
size and exact modification time set by the proxy. This assumes the proxy is
the only writer under `.p9-proxy-partials`. A change-time shift alone no
longer discards earlier ranges. Published files and partial files inherited
from an earlier run still require the recorded change time.

A client can flush a queued or in-flight read while other tags keep running.
Bulk RPCs have a ten-second reply deadline. If a secondary fails, the proxy
can forward the original read on its authoritative fid.

### Writes with a cache root

Run one caching proxy per root. It holds an exclusive lock on
`.p9-proxy-meta/owner.lock` until exit. Leave this file in place across
restarts. Other applications can still read published files. Separate
roots and writes made directly to the origin have no shared invalidation
channel. The ownership lock does not implement remote application locks.

For tracked plain 9P2000 writes, regular-file wstat and truncating opens,
the proxy invalidates the old cache generation before sending the request
upstream. The transaction retires verified ranges, hashes, aliases and
their containing listings. If that transaction fails the client receives
`Rerror` and the proxy leaves the upstream object untouched. A successful
write still requires the origin's reply, including its actual byte count.

A connection worker prepares these mutations and processes file stat and
read validation replies. Unrelated tags can continue through the socket
readers during a database wait. Requests on the writing fid retain their send
order. Overlapping writes on that fid share one invalidation until their
last reply or flush. The connection can defer up to 1,024 requests or
64 MiB, with room for a single larger negotiated frame. A new write that
cannot be queued fails before forwarding.

While a write is outstanding, reads and stats on the same object use the
original upstream fid, including through aliases in the same export. They
cannot refill the mirror with a pre-write observation. A lost reply leaves
the old generation invalid. The proxy never retries a write on its own.
After a disconnect a client may need to check the origin to determine
whether a write took effect.

The index records each outstanding write in the same transaction that
invalidates its old data. The proxy batches removal of completed records
in the background. If either connection closes with the result unknown,
the affected object stays on direct upstream reads across restarts.
A crash before the cleanup batch commits can also leave a completed
write in this state.

Check `unresolved_writes` in `stats` and the `unresolved write` paths in
`list active`. Once the origin has finished handling the request, use
`invalidate path/to/file` with the reported path to resume caching.
`invalidate all` clears every unresolved record and all cached data.
Neither command releases a write still in flight.

### Directory batching

On a directory cache miss, upstream reads start as soon as the open succeeds. By default
the proxy reads up to **1 MiB ahead per directory** and pipelines **eight
directory streams per client**. Each reply brings a batch of complete stat
records. The proxy uses its actual byte count to request the next page while
the client consumes earlier entries. Standard 9P requires that next offset for
each fid. Independent directory fids use separate tags and can make progress
concurrently. [Plan 9 read(5)](https://9p.io/magic/man2html/5/read)

* `--metadata-readahead SIZE` sets the unread window per directory.
  Zero disables speculative directory reads and sibling walks.
* `--metadata-depth N` sets the number of active directory windows per client
  and the maximum simultaneous sibling walks. With SQLite, it also limits how
  many cached directory opens can run at once on that connection. The default
  is eight and the supported range is 1 to 64. The directory windows can
  total up to 64 MiB.
  Cached opens share a separate byte budget with listings being captured for
  the index. Up to 64 such images fit within the same configured size limit.
  Small cached subfolders therefore need no upstream prefetch slots.
* Each speculative read fits the window, the upstream payload and the directory
  iounit. The page limit is 65,537 bytes, enough for one maximum-size stat
  with its two-byte size field. `--readahead` controls file data.

Linux mounts with `noextend` select standard `9P2000`. With metadata
read-ahead enabled, the proxy negotiates the client and upstream message
sizes independently. By default it offers enough upstream space for a
64 KiB page, or more if the client offers more. It honors the server's
cap and iounit and returns complete entries that fit each client read.
Bulk cache fills can use the larger upstream size too. Start the proxy with
`-v` to see the dialect, `client-msize` and `upstream-msize` for each connection.
[Linux 9P mount options](https://docs.kernel.org/filesystems/9p.html) · [Plan 9 version(5)](https://9p.io/magic/man2html/5/version)

Standalone builds directory listings on up to eight workers per connection.
Workers start on demand. Independent directory fids can finish out of order,
so a small directory can return while other scans are still running. Control
requests, replies and flushes retain their own 9P tags.

A rewind starts at offset zero and can pick up a refreshed cached listing.
Closing a directory cancels prefetch on that fid. A short read can leave a few bytes at the end of a Linux directory
buffer. When the next record fits the full buffer, the proxy returns zero
for the small remainder and keeps the record for the next read. An empty
response to such a small read does not establish the end of the directory.

After the target grants a read-only directory open, the proxy can replay a
complete listing for the same target, tree, user, path and directory QID.
The snapshot must fit the configured metadata window (up to 4 MiB per stored
listing) and have reached EOF with a sufficient read count. A scan already
in progress keeps its cursor. A partial listing can still populate the index for
individual child stats that a client requests.

With a cache root and a walk-checked standalone server, a repeated read-only
directory open can use the same user's recent successful open and complete
cached listing. A Linux-style clone, open, directory reads and clunk can all
finish locally. Each open has its own cursor. A reopened directory can pick up
a refreshed listing while an existing reader finishes its original one.
The directory's own listing and a fresh successful walk can cover a revisit
even when its parent was never listed. On a new connection the proxy sends
the listing capability probe alongside the attach. A first cached clone can
use the probe already on the wire.

For SQLite, the proxy starts workers on demand to read cached directories
and check the saved walks for their children. Another fid can finish opening
while a large listing is still being checked. Requests on the opening fid
wait in order. Flushing a local open releases its tag immediately and
discards any later result from the worker.

On a checked standalone export, the proxy remembers successful walks and
read-only directory opens for the lifetime of the client attachment. After the
metadata TTL passes, the same attachment can reuse matching entries while
the proxy checks the directory in the background. A permission change or
rename can therefore be visible one visit late, or longer if checks fail.
Seeing a complete, freshly verified listing also establishes the checked
names for that attachment. A later visit can fetch details for the first
time without waiting for the scan, provided each name still has matching
cached evidence for the same directory revision.
If a file manager walks and stats a path one component at a time without
listing the parent, the same attachment can reuse those results too. The
proxy still needs a matching walk and stat for each such name. It checks
expired entries in the background, and a new attachment must establish
the unlisted name again.
Missing or revoked evidence and changed identities still prevent reuse.
Disconnecting or attaching again drops this session-specific access. A new
attachment can reuse persisted access only within the adaptive TTL.

On a warm revisit the proxy also checks the directory QID up to once a second
per active directory. The ordinary expiry check detects changes to existing
children's attributes. Use `--no-directory-open-cache` to require an upstream
open on every visit. Regular file opens and mutations continue to go upstream.

Opening two different sibling directories within two seconds starts a
one-level lookahead on a scanner connection. The proxy pipelines standard
9P walks and read-only opens for the listed siblings that need them. It can
renew expired access to cached listings in groups. For cold siblings it
reads one page, confirms EOF and checks the directory revision before saving
the completed listings. Each sibling can advance independently. Larger
directories continue through ordinary demand reads. The batch is bounded by 128 directories
and the number of maximum-size records that fit in the combined metadata
windows. A single folder visit never starts a recursive scan.

As soon as a page arrives, its metadata is available for child fids.
If its name and full, nonzero-version QID match a fresh entry from the same
attachment, a client `Tstat` can use that entry's original wire bytes. A
first file read can also use the entry as its initial stat. A cold disk-cache
fill still checks the open bulk fid after reading.

With `--root` and an updated `--standalone` server, each directory page also
verifies the child names in that page. Standalone resolves each name with
the same filesystem lookup it uses for a walk and reports that object's QID
and attributes. The proxy can immediately answer a separate walk, stat and
clunk for each listed child locally, in any order. Positive lookups from a
live page can continue on that attachment while checks run in the background.
The proxy queues complete listings for the index without delaying the reply. When
the client clones a directory for reading, the proxy starts checking a saved
listing that is due for refresh. The clone and open can proceed during that
check. One directory check covers all its children.
A matching standalone stamp can also renew positive child lookups for the
requesting attachment while the index update is pending.

On replay, the proxy checks the saved child attributes and successful walks
together. A verified page can answer a burst of walks and stats from memory.
For up to five seconds after a complete, walk-checked standalone listing or
matching stamp, the proxy can also answer a single missing name such as
`.directory` locally. It can use the complete listing in the index before
this connection has read the directory. A new name may be invisible for
that interval.
Replaying the listing does not restart the timer. A shorter `--stat-expiry`
also shortens this interval. Partial listings, ordinary servers and missing
components in multi-name walks still require an upstream lookup.

After that interval, the first miss goes upstream while the proxy checks
the listing and up to twice `--metadata-depth` cached sibling listings in
the background. A lookup that needs a new attachment to confirm expired
walks can also start these sibling checks. This overlaps the checks when a
file manager probes one folder at a time. `--no-lookup-cache` disables
local missing-name replies.

For other servers, the first lookup of a listed child starts a pipeline of standard `Twalk`
requests for neighboring names in directory order. The proxy uses the same
unopened parent fid on the original connection. It queues up to 128 names.
Successful lookups stay with their directory pages, with a separate cache for
the last 1,024 names per client. Returning to a folder with a new fid reuses
those checks for the same attachment, path and directory QID. Each successful
speculative walk must return the QID from the listing. The proxy then clunks
its temporary fid while the next walks proceed. Reading names alone leaves
this pipeline idle.

A client can look up a child from its directory or walk a full path from the
mount root. The proxy can serve the walk, stat and clunk locally when each
component has a matching successful lookup for this attachment scope and parent
revision. An intermediate directory with only a successful walk uses the
shortest metadata TTL for reuse across connections.

On a cold lookup the proxy can send `Twalk`, `Tstat` and `Tclunk` together
on a temporary fid, each with a separate tag. This takes about one network
round trip for file details. It requires a cache root and a recognized
standalone server, which processes walk, stat and clunk in wire order. The walk
includes any cached directory prefix. The proxy checks the prefix QIDs
and returns only the components requested by the client. A successful walk
leaves a local fid. A client stat can join the in-flight stat, and a client
clunk can release the local fid immediately. Other servers use the ordinary
request sequence.

Looking up a regular file directly on a recognized standalone server starts
a background listing of its immediate parent if the file has no listing
metadata. When a child lookup misses below an already cached directory,
the scan starts alongside the private walk, stat and clunk. Siblings share the scan,
which checks EOF and the directory revision before saving their attributes
and successful walks together in the index. It reads no sibling file data and
does not descend into subdirectories. If listing is denied or the directory
exceeds the metadata window, direct file lookups still work. This lookahead
requires a cache root and a metadata window large enough for one maximum-size
stat (65,537 bytes). Set `--metadata-readahead 0` to disable it.

Linux can clone a cached, unopened file fid with a zero-name walk. The
proxy makes that clone locally on a checked standalone connection. The two
fids can be clunked independently and refer to the same checked identity.
Before a regular file open or modification, the proxy walks the original
path upstream, checks each object's identity and sends the operation to the
target. A replacement gets a stale-fid error. This extra walk can cost a
round trip if the client immediately opens a newly discovered file.
`--no-lookup-cache` sends client walks upstream and disables both this
pipeline and sibling walks.

Without a cache root, recent directory pages and successful stats remain in
memory on the client connection. Expired entries and version-zero QIDs go
upstream in this mode.

### Metadata and cached bytes

With `--root`, a matching indexed stat or directory listing is available on a
new connection and after a proxy restart. A hit returns immediately, including
when its refresh is due. The first use after restart also starts a background
check. Existing cache roots acquire the full wire records on their first
authoritative stat or complete listing after upgrading.
SQLite metadata, file and range lookups borrow independent read-only
connections. Each transaction keeps its own WAL snapshot. The proxy keeps
up to eight idle connections for reuse and opens more as needed. Server
backends use one separate repeatable-read session. Readers can see the last
committed snapshot while a bulk fill syncs its ranges. An invalidation fences
only the affected file while its new generation is committed. Read-only opens of matching
file revisions use that snapshot and directory-open grants are saved in
the background. A changed identity still withdraws the old evidence with
the connection lock released.

By default, an atime-only change leaves the stat bytes already in the index
in place. Linux reads use `O_NOATIME` where supported and permitted. On
FreeBSD, and when the NFS server maintains atime, use the filesystem's
noatime setting to suppress on-disk updates. `--atime` enables ordinary
filesystem reads and refreshes cached atime values.

Successful walks and new or unchanged directory stats go to a bounded
background publication queue. A mount can reuse its recent walk and stat
while the write is pending. An authoritative walk denial is returned
immediately and prevents local reuse of that name for the same user and
export until the background writer has withdrawn its proof. Required stat updates
release the client connection lock while waiting for the writer.
A successful upstream walk also schedules its cache comparison in the
background. A matching stat from the private lookup pipeline can answer a
waiting client directly while its index update is queued.

A refresh of a listed child checks its parent directory. When both peers run
this version and the origin uses `--standalone`, the server scans the direct
children's metadata locally. It returns a **32-byte SHA-256 stamp** covering
the directory QID and the exported stat records, including names, versions,
timestamps, modes, ownership and sizes. This also catches child changes that
preserve the parent's mtime. A match renews the cached listing and its child
stats together. A mismatch triggers a full directory read. The check takes
one upstream read when the background connection still has that stamp file
open. Opening a new standalone stamp fid pipelines its open and first read.
On an expired directory lookup, the proxy can start checking its saved
listing while the real walk and open are still in progress. Scan cost on the
server is proportional to the number of children.

The proxy discovers these capabilities through read-only named 9P attachments.
Both sides use standard 9P2000 messages. The v2 stamp identifies listings
that verify child walks. A matching v2 stamp also renews those walks in one
database transaction. Servers supporting the v1 stamp can still confirm
attributes. Servers without stamp support use ordinary directory reads.
Clients visiting the same directory share a background check.
Different directories can refresh concurrently up to
`--metadata-depth`. Separately collected stats use a background stat on the
selected path. Checks can finish after the triggering client closes its fid.
[Plan 9 stat(9P)](https://9fans.github.io/plan9port/man/man9/stat.html)

After a complete scan, additions, removals and changed attributes become
visible together on the next lookup or directory scan. A changed file
revision retires its verified byte ranges. An authoritative denial withdraws
cached evidence. A failed connection leaves the last complete observation
available to retry. Regular file opens
and mutations still go to the target. Authenticated attachments stay on their
original connection. `--stat-expiry 0` requests synchronous validation.

An authorized open of the same directory with a newer QID version can serve
the cached listing and request an immediate refresh. An expired stat for a
versioned file can likewise serve verified local bytes while the probe is
pending. Reads on the same open fid reuse the expired lookup for the
remainder of that second, including on partial files. Each read still checks
the cached generation. A read into a hole still verifies its upstream fill. A newly
observed file revision revokes the old byte ranges before the next read.

The default maximum metadata age is **five minutes**. At each authoritative
validation the proxy takes one tenth of the file's age since its mtime or the
last observed change, whichever is more recent. It applies a five-second
minimum and then the configured maximum. A just-modified file gets five
seconds by default, a ten-minute-old file gets one minute, and a file at
least fifty minutes old gets five minutes. `--stat-expiry 30s` lowers the
maximum. `--stat-expiry 0` validates every read. Hits and reopens retain the
original validation deadline. For persisted metadata this deadline schedules
the background probe.

A changed QID path, version, mode, type, size or mtime expires all cached ranges
for the file. Writes through the proxy, truncation, and manual invalidation
also retire the old generation. Only requested ranges plus readahead are
refilled. A bulk fill checks the opened object's stat after the read, and a
generation check prevents an older fill from republishing after a mutation.
A target that reports QID version zero gets a cold data cache on revalidation.
External changes that preserve every reported revision field can require
explicit invalidation.

The first attachment scope mirrors data directly under the cache root. Other
target, tree or user scopes use separate mirrors under `.p9-proxy-meta/trees`.
Verified downloads can serve client reads from a shared write queue while
background workers sync the mirror. The queue holds up to 64 MiB of payload,
coalesces adjacent queued ranges and serializes writes to each file. A full
queue stops speculative fills. Demand reads can still return upstream bytes.
A read that needs to open the mirror can use the upstream data channel
when the mirror writer holds the file lock. Existing pinned buffers and
queued bytes remain available during the write.
The index records durable byte ranges and the identity of the local
mirror. A preview can fill the beginning and end of a video while the middle
remains a hole. Only full coverage permits atomic publication at the normal
filename. If another local file already has that name, the proxy preserves it
and serves the completed download from staging. Publication records the device,
inode and change time from the final name after closing the writer.
The directory syncs after the rename run outside the database writer lock.
The proxy rechecks the generation and file identity before committing the
final location. Startup can recover a rename interrupted during those syncs.

The proxy hashes incoming bytes in memory with SHA-256, in blocks of up to
1 MiB. Short fills and holes can create smaller blocks. Each fill commits
its hashes and ranges in the same database transaction. A move that preserves
the inode needs no checksum reads. If the move changes the inode, or the
proxy restarts after the move but before recording the final identity, the
proxy checks blocks as readers request them. This can extend a local read
to the enclosing block boundaries. Publication and startup do not scan
file contents. Once a reader verifies the whole file from the start, later
opens can use the normal identity check.

If a block fails verification or has no digest from an older download, the
proxy requests those bytes upstream. Other matching blocks remain usable.
Until verification is complete, invalidation leaves the candidate at the
public name untouched. Older entries with a matching identity remain usable
without backfilling hashes. At startup the proxy moves intact, previously
indexed sparse mirrors into staging and preserves their verified ranges.
`invalidate path` covers the path, its descendants and indexed aliases.
`invalidate all` clears indexed data across scopes.

Importing an existing file
--------------------------

Leave the file at its usual path under the cache root. The first read
starts the import. Listing a directory or opening a file alone does no
hashing. The local copy must be a regular file of the expected size, and
the upstream open must confirm a versioned file in the same attachment
scope.

**The proxy can return unverified bytes from an existing local mirror.**
Keep only trusted copies under the cache root. With a recognized standalone
server, the proxy reads the local file immediately. A seek can read ahead
of a pending scan. The proxy compares modification times at 9P's
whole-second precision.

* If the times match, the proxy accepts the whole file without hashing it.
  Different content with the same size and timestamp will go undetected.
* If the times differ, the proxy checks SHA-256 hashes in the background.
  After the entire file passes, it sets the local modification time to
  the upstream value, leaving the access time alone. A failed scan never
  updates the timestamp. Bytes already delivered cannot be recalled.

These shortcuts exclude known stale mirrors and sparse downloads under
`.p9-proxy-partials`. A hole still needs data from upstream. With other
servers, local import requires verification before use.

For a checksum scan, the proxy uses saved hashes if they cover the entire
revision. Otherwise it requests one 32-byte digest per 1 MiB block,
including the final short block, over a separate read-only 9P attachment.
Each machine reads its own copy from disk. The scan starts at the requested
blocks and gives seeks priority between batches of up to 16 MiB. Readers
share a scan, which continues after close. Each successful batch enters the
index. After a restart, reading a missing range resumes the scan and skips
verified blocks.

The proxy runs up to two file-import workers and keeps at most 16
imports in progress. Additional uncached files use normal upstream
reads while the queue is full.

On a checksum mismatch the proxy logs the path, discards speculative
buffers and returns `Input/output error` on later reads through affected
open fids. Reopen the file to read from verified ranges or upstream.
The index remembers the mismatch across restarts. If the file changes
during verification or the checksum attachment fails, the scan stops and
affected readers fall back to their upstream fids. The proxy leaves the
existing copy in place, including when you invalidate its index.

Runtime CLI
-----------

In a terminal, the server shows a `> ` prompt. Use the arrow keys to edit a
line or recall commands. Ctrl-R searches the last 256 commands in this
session. Enter `quit` to stop the server, disconnect clients and close the cache.
Ctrl-D on an empty line closes the console and leaves the server running.
Piped commands use plain lines without prompts or command history.

Tab completes commands and options. With `--root`, Tab also completes
export-relative paths for `stats`, `stat`, `invalidate` and `rebind`. It
looks in the index and the local cache directory without contacting the
upstream 9P server. Directories get a trailing slash. The path takes the
rest of the line, so spaces, parentheses and apostrophes can be typed
directly. Pasted paths can also use surrounding quotes or backslash escapes.

```text
stats
stats movies/Tomorrow's Enterprise (2026).mkv
list active
monitor
monitor off
rebind 1 <source-sha256> movies/Example.mkv
set readahead 4mb
set stat-expiry 2m
invalidate all
invalidate path/to/file
help
quit
```

`list active` prints a snapshot, starting with the number of active jobs.
Each row includes the operation, elapsed time and path. Downloads, local
reads, readahead, readers waiting for readahead and cache writes include
the byte offset and count. A SHA-256 scan
shows the verified and total byte counts. Directory reads, background
metadata checks and outstanding control requests also appear. Idle
connections and completed work drop out of the list.
The `SQLite writer (...)`, `MySQL writer (...)` or `PostgreSQL writer (...)` row
identifies the operation and path holding the cache writer mutex. Its elapsed time starts at lock acquisition.
`write invalidation` includes time waiting for the writer. `upstream send`
and `client send` show output workers draining a blocked socket.

`-m` or `--monitor` starts tracing from the first request in proxy or
standalone mode, even with stdin redirected from `/dev/null`.

```sh
./p9-proxy -m -p 1564 --root /var/cache/p9 target-host:564
```

At the prompt, `monitor` toggles live request tracing. Use `monitor on`
or `monitor off` to select a state explicitly. The prompt stays available while tracing.
Each line starts with the event time in Unix seconds with three decimal
places. Requests include the operation, connection and 9P tag. The proxy records
the time before queuing the line for display.

```text
1797426000.007 stat 2  client conn=9 tag=7
1797426000.158 read 2 3 offset=3145745 count=8192  client conn=9 tag=8
```

The read is on fid 2, starting in zero-based 1 MiB block 3. Offset and
count are in bytes. Fids are local to a connection. `client` includes
requests served from cache, `upstream` shows the primary connection, and
`secondary` shows independent bulk, metadata and checksum connections.
The monitor prints walk names and request details without file payloads.
If output falls behind, a bounded queue reports dropped lines so transfers
can continue.

For pauses of a second or more, look for `elapsed_ms` in the monitor.
Match the connection and tag to the original request.

* `slow Rread` and `slow Rstat` show when a reply actually arrived.
  Their elapsed times can overlap because several requests are in flight.
* `retry` identifies the oldest missing reply when a silent socket is
  retired early. `timeout` records a full RPC timeout or a wait for a
  free read slot. A long client pause alone does not establish a timeout.
* `slow readahead` measures the client's wait for a pending fill.
  `slow cache-read` and `slow cache-write` measure local cache work,
  including lock waits and writeback.
* `slow directory-cache` measures a worker's cached directory open, including
  reading the listing and checking the saved walks. `slow Ropen` includes
  time spent queued and any upstream fallback.
* `slow connection-lock` measures time waiting to process a received request
  or reply. Slow upstream reply entries such as `slow Rwalk` measure time spent
  handling the reply after it has arrived.
* On the standalone server, `slow Tread` measures request processing
  and `slow send` measures writing a reply to the socket.

`invalidate all` clears every scope. Use `invalidate ./all` or
`invalidate "all"` to invalidate just a file named `all`.

`stats` reports bytes read from the server, bytes read by clients, cached bytes
read, cached bytes written, cache hit/miss counts, computed hit rates, stat
cache counters, invalidations, and current tunables.
`readahead_bytes` is the portion of `bytes_read_from_server` fetched by
background file reads. `readahead_waits` counts client reads that joined
a pending background fill. `readahead_wait_us` sums the wait time of
readers released to retry the cache. `readahead_stall_retries` counts
silent sockets retired early for a waiting reader. A request fulfilled from the cache after that
fill counts as a hit. A high hit rate can therefore coexist with upstream
traffic. `cached_bytes_written` counts newly stored bytes once the fill
commits. `cache_write_queue_bytes` includes writes in progress. Compare
deltas over the same interval across all clients.
`partial_ctime_changes` counts fills that retained a private partial after
its change time shifted. `partial_resets` counts replacements of indexed
staging files after a failed local identity or timestamp check or a missing file.
`imported_bytes` counts bytes accepted from existing local files by
timestamp or checksum.
`imported_files` counts completed imports and `import_mismatches` counts
failed checksum comparisons. Imported bytes do not count as cache writes.
`stats <relative-path>` (also `stat <relative-path>`) checks the local file
and reports verified coverage for each indexed attachment scope. The
`(imported)` label identifies data accepted in place. For partial
files it includes the number of ranges, first verified byte offset and
exclusive end of the last range. Gaps can occur between those bounds. A missing
or changed local file shows its indexed byte count and the failed check.
Files awaiting block verification report indexed bytes and
`SHA-256 checked on read`.
For a cached directory the same command reports the indexed entry count,
the age of the listing and whether the origin checked the walks. The age
is measured from the upstream observation even after a local replay.

For a completed file published by an older proxy with the wrong local identity
or change time, run `sha256sum` on the original file on the upstream server.
Use its 64-character digest and the tree number from `stats` in the `rebind`
command above. The path is the rest of the line and may contain spaces. The
explicit `rebind` command hashes the whole local file, checks that both it
and the indexed generation stayed stable, then records the final device,
inode and change time. This
repairs the existing managed mirror without transferring its contents.

`invalidations` counts explicit invalidate
commands. `stat_cache_expired` counts expired metadata lookups.
The existing `sqlite_metadata_hits` counter includes stat replies and directory
snapshots served from any index backend. `metadata_probes` counts background refresh attempts and
`metadata_probe_errors` counts failed attempts. `metadata_stamp_checks`
counts complete stamps received from standalone servers. `metadata_stamp_hits`
counts listings renewed from a matching stamp.
`directory_cache_hits` counts scans that used a complete cached listing.
`directory_open_cache_hits` counts read-only directory opens answered locally.
`local_file_opens` counts verified descriptors acquired for completed files.
`local_partial_opens` counts descriptors acquired for individual ranges of
partial files. `local_lock_wait_us` measures time spent acquiring the proxy's
per-file read lock before opening a mirror. `block_checks` counts SHA-256
comparisons on reads. `block_check_failures` counts mismatches and missing
hashes.
`local_buffer_hits` counts reads fulfilled from the connection's local read buffer.
`local_pread_calls`, `local_pread_bytes` and `local_pread_us` count successful
reads of cache files, the bytes returned including local read-ahead, and the
total time spent in those calls in microseconds. These include operating
system page cache hits. On a complete sequential reread, compare the change
in `local_pread_bytes` with `cached_bytes_read` to detect overlapping reads.
`directory_upstream_reads` counts demand and speculative directory reads in
split-read mode, including EOF probes.
`walk_readahead_requests` counts speculative sibling walks sent upstream.
`walk_cache_hits` counts client walks answered from successful cached lookups.
`listing_stat_hits` counts stats answered from complete checked pages in
memory. `negative_walk_hits` counts missing names answered locally.
`upstream_walks` counts foreground walks on the control socket, including
clones and walks needed to bind cached fids. `upstream_walk_failures` counts
errors and partial walks on that path. These counters exclude speculative
sibling walks and background metadata scans.
