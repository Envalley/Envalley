# Envalley Hub

Run one Linux executable to manage personal and shared spaces. It contains
the Web client, HTTP API and SQLite. You can sign in, invite a teammate and
grant an automated client access to one space. Members can compare existing
Docker Engines and check whether a site meets the requirements of a Linux
workspace. No external account service, mail server, JavaScript runtime or
separate database is required.

## Run the Hub

Copy `dist/envalley-hub` to a machine of the build architecture with standard
Linux runtime libraries (tested on Debian 12 x86-64). Use a dedicated,
unprivileged user on a local filesystem with file locking and SQLite WAL
support. The kernel and container policy must allow `openat2` (Linux 5.6+).

```sh
# Once, under an existing readable and writable parent (rwx)
./envalley-hub init ./hub-data

# On every start
./envalley-hub serve ./hub-data
```

1. At `init`, enter the administrator login, a new password and its confirmation.
   All three prompts hide input. Only this local command creates the administrator.
   It creates a new directory and exits.
2. Open the **Open** URL printed by `serve`, normally
   [http://localhost:8080/](http://localhost:8080/). Use `localhost` in the
   browser even though the listening socket is `127.0.0.1`. Sign in with
   the credentials you just created. Your **Personal** space opens first.
3. Under **Account**, you can change your password or register an OpenSSH
   Ed25519 public key. Under **Manage spaces**, create a space and invite
   another person. For access from another machine, set up
   [HTTPS before creating the invitation](docs/access.md#network-access).
   A localhost link points to the recipient's own computer.
4. To compare sites, copy the **Space ID** and stop the Hub. Follow
   [Register a site](docs/sites.md#register-a-site) to bind an existing
   Engine over a private Unix socket or mutual TLS. Restart the Hub and
   select that space. Under **Sites**, choose a target and review the release.
   Try **Defaults**, **Development**, then edit a limit. **Check selection**
   verifies the visible values without creating a workspace or reserving
   capacity. The [same check by API](docs/sites.md#check-a-selection-by-api)
   accepts a personal or automation token for that space.

Use a current browser with secure cookies, Web Locks and site storage enabled.
Use plain HTTP only on a trusted local machine with trusted localhost services.
Ports on one host share cookies. The installation ID in each cookie name
lets independent installations coexist. It does not isolate a service from
other services on that host.

Set `HOST` to a listening IP address and `PORT` to a decimal number from 0
through 65535. Port 0 selects a free port. Only `127.0.0.1` and `::1` use the
automatic localhost URL. Set `ENVALLEY_PUBLIC_ORIGIN` for any other address.
The Hub speaks HTTP. Keep the listener
private and terminate TLS at the [proxy](docs/access.md#network-access).
Stop with Ctrl+C or SIGTERM and wait for exit. Allow five seconds for slow
HTTP connections plus time to finish accepted changes on disk.

### Local operator

- Logins have 1–64 ASCII letters or digits, with `.`, `_` and `-` also allowed
  after the first character. They are stored in lowercase. Passwords have
  15–256 Unicode scalar values after NFC normalization. Spaces and case
  matter. Use one line without NUL, CR or LF. Avoid the login itself and
  repetitions of a single character.
- For unattended use, provide the same fields over **private standard input**,
  one complete UTF-8 line per field, including the final newline. Never put
  passwords in command arguments, environment variables, URLs or shell history.
  Check the exit code even if output is blocked or interrupted.
- The user who initialized the directory owns it (0700) and its independent
  `installation.json` record (0600). Keep the record, `hub.sqlite3` and all
  SQLite sidecars private and together. Mount the directory as a unit.
  Links and individual mounts for those files are rejected. Never edit or
  replace them while the Hub runs. The local operator has direct control of
  the installation. Granting Web access does not confer that authority.
- Keep the operator's original local record independent of any database
  copy. Never use a record supplied with a copy as proof of the installation.
  Matching IDs cannot distinguish an older copy of the same history.

Stop the Hub before inspection, site registration or password reset.

```sh
./envalley-hub inspect ./hub-data
```

`inspect` uses the operating-system owner and local record, without signing in.
It reports installation and history IDs, recorded active grants, registered
sites and the last 100 access events by ID when readable. Exit 0 means the
read-only consistency checks passed (write access is still required for
`serve`, `register-site` and `reset-password`).
Exit 2 means **inspection only**: the database is missing, inconsistent, or
unreadable for normal use. Exit 1 means the command failed, for example
because the directory is busy, the local record could not be verified, or
the full report could not be written to standard output within 250 ms.
Inspection neither repairs the database nor enables access.

**Resetting a forgotten password revokes that person's personal API tokens
and SSH registrations and cancels their unused invitations.** Memberships
and independent automations remain. Supply the new password twice and
deliver it privately to the account holder. Replace `LOGIN` with their login.

```sh
./envalley-hub reset-password ./hub-data LOGIN &&
  ./envalley-hub inspect ./hub-data
```

For a known password use **Account** in the browser. This signs the person
out of all sessions while preserving tokens, SSH keys and invitations.

### Start and recovery problems

- **Store in use** — wait for the owner to exit or choose another installation.
  Only one process can own a directory, even when idle or reached via an alias.
- **Open failed** — check the path, user, permissions, local locking, disk
  space and `inspect` output. This build accepts one schema. Preserve any
  incompatible store intact and use a new directory for a fresh installation.
- **Interrupted operation** — inspect the stopped installation before retrying.
  A crash can happen after commit but before the reply. A consistent store
  can reopen with its committed changes. For a known incomplete new install,
  preserve the whole directory and initialize an unused path. Do not copy
  back individual files or infer authorization from a database copy.
- **Bind failed** — check the address and choose a free port, then retry `serve`.

## HTTP contract

The [OpenAPI document](docs/openapi.yaml) specifies the routes, request bodies,
authorization and errors, including the environment file-reading endpoints
(`POST /api/spaces/{spaceId}/environments/{environmentId}/files/{probe,list,read}`).
See [access and API examples](docs/access.md) for team setup, one-time secrets,
client requests (including the independent Python file client), Nginx TLS
configuration and recovery after lost replies.

`GET /api/status` is public. It returns uncached JSON with two public IDs.

```json
{"storeId":"0123456789abcdef0123456789abcdef","runId":"fedcba9876543210fedcba9876543210"}
```

The store ID survives restarts. The run ID changes on each start. Compare
the page footer with `curl -fsS http://localhost:8080/api/status`. **Connected**
means that status request succeeded. The page offers **Retry** after a
failure or five seconds without a response. Startup checks the schema,
installation identity, WAL, full synchronization and write access. A status
response cannot predict the success of the next write.

| Request | Response |
| --- | --- |
| `GET /` | Embedded HTML, `no-store` |
| `GET /assets/<fingerprinted file>` | JavaScript or CSS, immutable for one year |
| Unknown API path, including `/api` and `/api/status/` | JSON `404 not_found` |
| Unsupported method on a known API path | JSON `405 method_not_allowed` with the route's `Allow` list |
| Missing Web page or asset | `404` without HTML |
| Unsupported method on a known Web resource | `405` with `Allow: GET, HEAD` |

Query strings do not affect routing. `HEAD` applies the same checks as
`GET` and omits the body. All API responses use `Cache-Control: no-store`.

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

For each development checkout, prepare the archive, run setup and build,
then initialize as the same non-root user who runs Compose. Use synthetic
credentials and data. The following commands also use `jq`.

```sh
dist/envalley-hub init .local-data  # once per tree
make info json=1
```

If `.result.standPorts` has no Web lease, reserve this tree's ports with
`sh .devkit/runtime/devkit.sh cli stand reserve .`. While the stand is stopped,
write its assigned Web origin to the local data directory.

```sh
web_port="$(make info json=1 | jq -er '
  .result.standPorts[] | select(.service == "web" and .hostIp == "127.0.0.1") | .first
')" &&
  printf 'http://localhost:%s\n' "$web_port" > .local-data/web-origin &&
  make up &&
  make info json=1 &&
  printf 'Open http://localhost:%s/\n' "$web_port"
```

Check the actual lease before signing in. Use the printed **Web** URL. Vite
proxies `/api` with that Host and Origin. The direct Hub port also serves
public status. `make up app=web` starts both services. The Hub reads one
origin from its data mount at `/var/lib/envalley/web-origin`. Web masks
`.local-data` with an empty tmpfs.

`make down` keeps the data and leases. `make down cleanup=1` releases the ports.
After a lease change, stop this tree and repeat the origin step. Before
removing a worktree, check for any data you need to keep, including ignored
files. For an interrupted init, follow [the recovery
instructions](#start-and-recovery-problems) and keep the development mount
name `.local-data`.

See the [verification guide](docs/verification.md) for runtime and rebuild
checks, including [site selection on independent Engines](docs/verification.md#site-selection),
and the [DevKit workflow](.devkit/runtime/GUIDE.md) for tooling.
