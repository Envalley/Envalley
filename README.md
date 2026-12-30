# Envalley Hub

One Linux executable serves a React status page and a read-only HTTP API. The Hub
stores its identity in a local SQLite database. The page shows which store and
which running process answered its request.

## Run the Hub

Copy just `dist/envalley-hub` to a machine of the build architecture with
standard Linux runtime libraries (tested on Debian 12 x86-64). Use an unprivileged
account and a local filesystem with file locking and SQLite WAL support.
The kernel and any container policy must allow `openat2` (Linux 5.6 or newer).
The executable contains SQLite and the Web files. It needs no source tree,
Docker, JavaScript runtime or external database.

```sh
# Once, under an existing writable parent
./envalley-hub init ./hub-data

# On every start
./envalley-hub serve ./hub-data
```

Open [http://127.0.0.1:8080/](http://127.0.0.1:8080/) and compare both IDs with
`curl -fsS http://127.0.0.1:8080/api/status`. Use the printed address if you set
`HOST` (an IP address) or `PORT` (decimal 0–65535, with 0 for an available port).
Keep the listener on loopback. The status endpoint has no authentication or TLS.
Stop with Ctrl+C or SIGTERM. Wait for exit before starting another instance.
Check the exit code of `init` and failed launches. A stalled output pipe
can prevent the last message from reaching its reader.

`init` creates a new private directory (mode 0700 before any additional umask
restrictions), commits one store ID and exits. `serve` requires the existing
directory and `hub.sqlite3`. Both commands interpret relative paths from the
working directory. One Hub owns the directory even when idle. A second owner
fails immediately, including through an alias of the directory.

- **Store in use** — stop the owning Hub or use a separate store. Changing the
  port cannot give another Hub ownership.
- **Open failed** — check the path, permissions, local locking and available
  space. Keep the whole directory together, including any SQLite journal files.
  Mount the directory as a unit. The Hub rejects links and individual mounts
  for the database and its journal files. Never replace or edit files under a
  running Hub. After a process crash, start `serve` on the same directory.
- **Interrupted initialization** — confirm the creator exited. If the directory
  exists, establish where it came from before opening it. Stop if unsure.
  Try `HOST=127.0.0.1 PORT=0 ./envalley-hub serve ./hub-data` and keep a working
  store. Resolve ownership or access errors before proceeding. Only for a known
  new, incomplete initialization, preserve the entire directory separately
  and run `init` on an unused path.
- **Bind failed** — check the address and choose a free port, then retry `serve`.

## HTTP contract

`GET /api/status` returns `200 application/json` and `Cache-Control: no-store`.
Both fields are public identifiers of 32 lowercase hexadecimal digits.

```json
{"storeId":"0123456789abcdef0123456789abcdef","runId":"fedcba9876543210fedcba9876543210"}
```

The store ID survives restarts. The run ID changes on each start. The page
requests the pair once, with a five-second timeout and a **Retry** button on
failure. **Connected** means the Hub answered that request. At startup the Hub
checks the schema, WAL, full synchronization and write access by beginning and
rolling back a transaction. The status response makes no promise about a
future commit or remaining disk space.

| Request | Response |
| --- | --- |
| `GET /` | Embedded HTML, `no-store` |
| `GET /assets/<fingerprinted file>` | JavaScript or CSS, immutable for one year |
| Unknown API path, including `/api` and `/api/status/` | `404` with `{"error":"not_found"}` |
| Unsupported method on `/api/status` | `405` with `{"error":"method_not_allowed"}` |
| Unknown Web path or missing asset | `404` without the Web page |
| Unsupported method on a known Web resource | `405` |

Query strings do not affect routing. `HEAD` returns the GET headers without a
body. API errors are uncached JSON. All 405 responses include `Allow: GET, HEAD`.

## Build from a clean checkout

Use Linux x86-64, GNU Make, Git, a local Docker Engine with Docker Compose 5.0.0+
and a POSIX shell. Install GNU coreutils (including `sha256sum`, `install`,
`timeout`), awk, grep, sed, curl and trusted CA certificates. Initial setup
requires network access. [DevKit v0.6.0](https://github.com/docouno/devkit/releases/tag/v0.6.0)
pins the build tools inside containers.

### Prepare Unica first

The Web dependency is an archive built from a pinned
[Unica commit](https://github.com/docouno/unica/tree/a380c6d60993ede6020eec12d784e960097ddaad).
Run this in a fresh directory outside either project. Developers and CI use the
same steps. Unica uses its own pinned DevKit.

```sh
umask 022
git clone --no-checkout https://github.com/docouno/unica.git unica
git -C unica checkout --detach a380c6d60993ede6020eec12d784e960097ddaad
make -C unica help
make -C unica info
make -C unica setup
make -C unica package package=ui
git -C unica rev-parse HEAD
git -C unica status --short
UNICA_DIR="$(cd unica && pwd)"
cat "$UNICA_DIR/packages/ui/release/package-receipt.json"
sha256sum "$UNICA_DIR/packages/ui/release/docouno-unica-0.1.0.tgz"
```

Confirm the commit, a clean Git status and a matching receipt. The archive's
SHA-256 is `ad4f85cd51d2fefc505dab51f1f3082106b38e55996532fe7eb34491a3666e96`.
Reuse this archive for each checkout. From the Envalley root in the same shell,
copy it as a regular file before setup.

```sh
git check-ignore -v .local-deps/unica.tgz &&
  install -Dm0644 "$UNICA_DIR/packages/ui/release/docouno-unica-0.1.0.tgz" .local-deps/unica.tgz
make help
make info
make setup
make doctor
make check
make test
make build
```

`Missing local dependency` can occur even during Rust setup because DevKit
validates the workspace. Restore the archive at that exact path. On an integrity
mismatch recheck the commit and rebuild from a clean clone. Keep the lockfile
unchanged.

### Daily development

Run `make check test build` after setup. Vite builds once per invocation before
Cargo compiles the Hub. Vite bundles the client into one script. Import
assets from source. Vite's `public/` directory is disabled so files cannot
bypass processing and fingerprinting. A warning about an asset left for
runtime resolution fails the Web build. Rust embeds `index.html` and its
linked JS and CSS at compile time. Other output in `apps/web/dist/` fails
the Hub build.

A delivery build invalidates the previous output first and atomically installs
`dist/envalley-hub` after all requested gates and snapshots succeed. This uses
DevKit's Cargo **dev** profile. Keep any running installation in a separate
directory.

`make build app=hub` also produces the executable. `make build app=web` only
builds the Web client. Run mutating commands sequentially in one checkout.
Use separate, non-nested [Worktrunk](https://worktrunk.dev/) worktrees for
parallel stands. For example, `wt switch --create --no-cd --yes hub-experiment`
creates a branch. Check `wt list` for the actual path and base. Leave autostart
off until each tree has its archive, dependencies and data.

For each development checkout, run setup and build as above, then use the same
non-root user for initialization and Compose.

```sh
dist/envalley-hub init .local-data  # once per tree
make up
make info json=1
make down
```

The development mount requires the exact name `.local-data`. For a confirmed
incomplete initialization, stop the owner and move the whole directory aside
before repeating `dist/envalley-hub init .local-data`.

DevKit leases loopback ports for the Hub and Vite. Vite proxies `/api` to that
tree's Hub. `make up app=web` starts both. The Hub binds `.local-data` at
`/var/lib/envalley` and Web masks that directory in its workspace. Use synthetic
development data. `make down` preserves the store and leases. `make down cleanup=1`
releases ports. Removing a worktree can discard everything inside it, including
the store.

See the [verification guide](docs/verification.md) for runtime and rebuild
checks, and the [DevKit workflow](.devkit/runtime/GUIDE.md) for tooling.
