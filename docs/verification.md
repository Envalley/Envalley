# Verify a Hub build

Use a clean checkout, disposable stores and the [pinned archive](../README.md#prepare-unica-first).
Keep test executables outside the checkout. Record the commit with `git rev-parse HEAD`.
The automated tests use temporary directories, real subprocesses and loopback
sockets. Use synthetic data. Do not retain terminal contents, request or
response bodies, authorization headers, secrets, cookies or unredacted
screenshots. Check for synthetic values in logs without printing them.

## Clean build

1. Before copying the archive, confirm `make setup` fails with a missing local
   dependency. Copy it, run `make setup`, then move the local copy aside and
   repeat the check with the warm cache. Restore it and run setup again.
2. On that copy alone, change one timestamp byte in the gzip header. For
   example, write `printf '\001' | dd of=.local-deps/unica.tgz bs=1 seek=4 conv=notrunc`
   after checking the original byte is zero. `gzip -t .local-deps/unica.tgz`
   should still pass. Expect an integrity error from `make setup`. Restore the
   original archive and rerun setup without changing the lock.
3. Run `make doctor`, `make check`, `make test` and `make build` separately, then
   `make --trace check test build`. Expect one execution of `build-web` in the
   combined invocation, a clean `git status --short` and a single executable
   in `dist/`. Check `readelf -d dist/envalley-hub` for system libraries only.

## Standalone runtime

Copy only `dist/envalley-hub` into a writable directory on a clean Debian 12
x86-64 system. Use a non-root account. Keep outbound networking disabled for
this test. Unset `HOST`, `PORT` and `ENVALLEY_PUBLIC_ORIGIN`.

1. Interrupt `./envalley-hub init abandoned` during password entry. Expect
   no store and restored terminal echo. Repeat with mismatched confirmation.
   Run `./envalley-hub init data` with a fresh login and a password of at
   least 15 characters. Check that the input stays hidden. Confirm directory
   mode 0700 and file modes 0600. A second init of `data` must fail even
   with valid input.
2. Run `./envalley-hub inspect data` before serving. Expect exit 0, one
   administrator and one personal membership. In a separate new installation,
   repeat initialization with a private input pipe containing the login and
   the same password twice, each on a complete line.
3. Start `./envalley-hub serve data`. Check the only listener for that process
   is `127.0.0.1:8080`. Use the printed `http://localhost:8080/` in a browser.
   Confirm that private data is hidden before sign-in. From a second terminal
   check the public and anonymous responses.

```sh
origin=http://localhost:8080
curl -i "$origin/api/status"
curl -i -H 'Accept: text/html' "$origin/api/absent"
curl -i "$origin/assets/missing.js"
curl -i -X POST "$origin/api/status"
curl -i -X PATCH "$origin/api/session"
curl -i -H 'Origin: http://localhost:9000' "$origin/api/status"
curl -i "$origin/api/spaces"
```

Expect a pair of IDs, a JSON 404, a Web 404 without HTML, two JSON 405s,
public status without `Access-Control-Allow-Origin`, and an uncached JSON
401. Compare `Allow` as a set. Status allows GET and HEAD. Session allows
GET, HEAD, POST and DELETE.

Check the footer against the two public IDs. Verify the `frost-light` theme,
JS and CSS, no external requests and readable, selectable IDs at 360 CSS px
without horizontal scrolling. Block the status request and reload. Remove
the block and use **Retry** from the keyboard. Expect one new status request
and the sign-in form. Try a wrong password, then sign in and reload. Verify
the same account and personal space. Open another profile and sign in again.
Sign out in one profile. Refresh the other and check it remains signed in.
Sign back in to the first, change the password in **Account** and confirm
both profiles now require the new password.

### Ownership and recovery

- With the first process idle, run `PORT=0 timeout 2 ./envalley-hub serve data`
  and `./envalley-hub inspect data`. Both should exit 1 with a busy-store error.
  Repeat through an alias of the directory. The original process must return
  both original IDs.
- Sign in before each of SIGINT, SIGTERM and SIGKILL. Signal only your own
  process. Wait for exit, inspect the stopped store, restart and reload.
  Expect a new run ID, the original store ID and no session. Repeat with
  `PORT=0` and compare the printed port with the actual listener. After exit
  compare the store ID independently with
  `SELECT store_id FROM hub_metadata WHERE id=1` in read-only SQLite.
- Bind the complete test directory at two paths in a disposable container.
  Start on one path and expect a busy store on the other. On the stopped
  installation mount a disposable marker over just one file at a time.
  Cover `installation.json`, `hub.sqlite3`, `hub.sqlite3-wal`, `hub.sqlite3-shm`
  and `hub.sqlite3-journal`. Expect a separate-mount error and intact marker.
- On a separate stopped test store move the database and all SQLite sidecars
  out together. Leave its local record in place. `inspect` should return 2
  and identify the installation as inspection only. Serving and password
  reset must fail. Without the record even inspection must fail with exit 1.
- `make test app=hub` also covers full output pipes, interruption before
  and after SQLite commits, a committed WAL with an incomplete main file,
  and refusal to repair inconsistent stores. The shutdown test sends SIGTERM
  during an incomplete HTTP body and a stalled response. It checks the
  five-second network grace period, a ten-second outer limit, directory
  ownership and one accepted change after its client disconnects.

## Access across spaces

Use the [HTTPS setup and client example](access.md) with a test certificate
trusted by two independent profiles. Expose only the TLS proxy to the
second profile. Disable access logs and traffic capture. Use the same
synthetic logins in the browser, independent client and stopped-store checks.

1. As the administrator create **Studio**. Invite a new login. Open the link in
   the second profile and confirm the fragment disappears. Cancel the link
   before submission. Expect rejection. Issue a new link, confirm its origin
   and accept it once. Sign in as the member and verify their personal space
   and Studio. In the administrator profile, create **Workshop** and add
   the same login using **Add existing**.
2. Compare the shared space and actor IDs in both profiles. The shared ID
   matches and actor IDs differ. A member has no administrative controls.
   Use [the documented HTTP calls](openapi.yaml) to confirm that the other
   person's personal space is hidden even by exact ID and that an unrelated
   parent and child ID cannot be combined. Verify a write originating on
   another port returns 403 and changes no grant.
3. As the member, create one personal token in each team. Use the independent
   client for both. Compare the actor IDs. Read Workshop with the Studio token
   and expect 404. Register two independent Ed25519 public keys. Remove one
   and revoke the Workshop token. Verify that only the second key remains
   and that the Workshop token returns 401. Keep the Studio token active.
4. Create an automation in Studio. Check its unique actor ID and one-space
   scope. Remove the administrator from Studio. They can still manage it
   but cannot read it under **Your spaces**. The automation keeps working.
   Add the administrator back. Verify the member's Studio token can still read
   Studio. Note the member's current membership ID. Remove the member, check
   the token returns 401, then readmit the member. Verify the membership ID
   changed and that the old token still returns 401. Revoke the automation
   separately and confirm its token returns 401 after restart.
5. In two visible windows of one profile, delay a successful token-creation
   response without logging it. Switch accounts in the other window. Deliver
   the old response. Its secret must never appear in the new context. Repeat
   with a delayed sign-out response. A new sign-in must wait for the cookie
   change. Drop a revocation reply and verify the original ID against the
   current list. Do not retry by name.
6. On a disposable installation, create an unused invitation, a personal
   token, a key registration and an automation. Stop the Hub. Run
   `./envalley-hub reset-password data LOGIN` for the issuer. Compare
   `inspect` before and after. The personal token, key and invitation should
   be gone. The automation and memberships must still work after restart.

### Revocation and audit

`make test` runs the [paired-stream checks](../apps/hub/src/access/tests/streams.rs)
through the same decision service as HTTP. No external SSH server or guest
is involved. To see the timing line on its own, run

```sh
make exec app=hub command='cargo test --locked --offline --lib exclusion_under_backpressure -- --nocapture'
```

Check the 20-request baseline (target below 50 ms), then p95 for 100 protected
reads with a paused reader (below one second). The test pauses both a complete
chunk and a partial write between the 4096-byte relay buffer and 64-byte
endpoints. Removal must prevent further handoff before the success response.
Observe both endpoints close within five seconds. Already accepted bytes
can still arrive. Release a pending opening only after readmission and verify
it fails. Confirm the other person, spaces and automation keep transferring.

For an independent audit check of the browser and HTTP scenarios, stop that
Hub and open its complete store through a read-only SQLite connection.
Compare membership IDs, initiators, affected actors and event order with the
observed outcomes. `inspect` shows the most recent 100 events. Select the
fields needed for comparison when checking earlier decisions.

```sql
SELECT sequence, action, initiator, subject_id, credential_kind, credential_id,
       space_id, target_id, grant_id, result, reason, suppressed
FROM access_events
WHERE action IN ('add_member', 'remove_member', 'revoke_token', 'revoke_automation')
ORDER BY sequence;
```

The paired-stream test checks its own temporary database before removing it.
It matches an excluded membership to channel events by `grant_id` and
matches phases by `attempt_id`. It also checks that a local close alone
produces no peer confirmation.

To exercise a storage failure, use a small dedicated test filesystem for
one disposable store. Establish two browser sessions. Fill only that filesystem
with a disposable file until event writes fail. A protected refresh must
hide private data and the operator should receive a storage diagnostic.
**Sign out** in the established context must still send DELETE without a
successful preliminary read and return 204. Free the test space and verify
that the first session is gone and the second still works.

## Site selection

Use a fresh copy of the executable and a disposable installation outside
the checkout. Run [the registration steps](sites.md#register-a-site) as
the installation owner. For an automated run without Docker access,
`make test` covers private Unix and mutual TLS simulators, controlled time,
authorization, snapshot order and the browser. The following independent
check also needs three live test Engines.

### Prepare and measure

- Use two browser profiles on the same trusted Hub origin. Create **Studio**
  and admit a second person. Obtain a Studio token for that member, an
  independent Studio automation token and a token for the first person's
  **Personal** space. Keep them separate. Use the
  [Python client](sites.md#check-a-selection-by-api) in a separate process.
- Provide **Builder** and **Runner** for Studio and **Private** for Personal.
  Use three distinct Docker Engines supporting API v1.53, including at least
  one independently managed VM. Verify each Engine ID directly with the
  machine operator and confirm ownership from the VM console. Check each
  is Linux amd64 with at least two logical CPUs, 2048 MiB total memory,
  CPU period, CPU quota and memory limit support. Record versions, platform,
  transport and verification method without host identifiers.
- Provide a dedicated Unix socket for Builder and a separate route to the
  same Engine over mutual TLS. Use private mutual TLS routes for the other
  two. Verify each server rejects clients without the intended credentials.
  Use a separate observer connection for each Engine. Declare guest routing
  only for the two Studio sites. The test only checks the declaration.
- Before taking a baseline, designate one disposable running Linux container
  on Builder. It must be safe to run one busy CPU thread there. For example,
  use an operator-prepared BusyBox container with `sh` and `timeout`.
  Include its full ID as `statsContainerId` only on Builder. Never borrow
  another tenant's workload or interrupt a shared daemon.
- From the independent observer take a private, in-memory inventory on each
  Engine. Read `GET /v1.53/containers/json?all=true`, `/v1.53/images/json?all=true`,
  `/v1.53/volumes` and `/v1.53/networks`. Compare by object ID or volume
  name including container state, mounts and network attachments. Exclude
  human-readable elapsed uptime. Confirm the test container is running.

Instrument each dedicated Hub route at a trusted, authenticated endpoint
or a test relay. Preserve the verified upstream identity and keep both
requests of a cycle on one connection. A local relay may accept connections
on a protected Unix socket and forward them over verified mutual TLS.
Disable request logs, packet capture and traces. Count **every** request by
site and 15-second cycle. Exclude the operator and observer by using separate
routes. Classify requests before forwarding with this rule, using the
private authorized ID as `container` on Builder and `None` elsewhere.

```python
def category(method, target, container):
    if method == "GET" and target == "/v1.53/info":
        return "info"
    if container and method == "GET" and target == (
        f"/v1.53/containers/{container}/stats?stream=false&one-shot=true"
    ):
        return "stats"
    return "other"
```

Before connecting, exercise the counter with synthetic requests for both
accepted paths, a changed ID, changed query and wrong method. Verify the
last three increment **other**. Reset counters. Retain only aggregate counts.

### Bind and check access

1. Stop the Hub. Prepare one profile per route as in
   [Connection files](sites.md#connection-files). Run `register-site` once
   per Engine using the correct space IDs. Register Builder through its Unix
   socket. Expect three different site IDs. Try its other profile in Studio
   and Personal. Repeat both attempts with only its Unix route disconnected.
   For each attempt confirm one successful `info` on the alternate route
   and the error `Registration not permitted` without the existing binding.
   A profile or connection error does not establish a conflict. Use
   `inspect DIR --site` to verify the three pairs and `not_registered` for
   the alternate profile. Restore the route.
2. Reset counters, start `serve` and leave a complete cycle without site
   readers. Expect one `info` per site, one `stats` on Builder alone and
   zero **other**. Sign in again in both profiles. Match the names and IDs
   of both Studio sites in both windows and with both Studio tokens. The
   first person's browser and personal token see only Private in Personal.
   The second person's Personal is empty. Check that public status, browser
   data and diagnostics contain no connection material or container IDs.
3. Compare `GET` and `HEAD` on the list and POST checks from multiple
   readers within another full cycle. Include valid and incompatible
   settings, an extra parameter (400), an unknown well-formed release
   digest (409), a site from another space and an unknown site (both 404).
   Use the same headers as the Python example. A request using the wrong
   Origin must fail with 403. Confirm identical Docker counts for complete
   successful cycles with and without readers.
4. Save the second person's current membership ID. Delay a successful list
   reply in their browser. Remove the member. Expect 401 with the old
   token and 404 for Studio from the signed-in former member. Refresh the
   browser and release the reply. The old cards must stay hidden. Readmit
   the person. The old ID on a cookie check still gives 404 and the old
   token gives 401. The new ID works. Check the automation throughout.

### Compare observations and choices

- Sample the authorized container independently using the same single-shot
  stats path. Keep the two `read` timestamps and `cpu_stats.cpu_usage.total_usage`
  counters in memory for each interval. Subtract the integer counters first.
  Compute `100 × delta usage / elapsed time` with both in nanoseconds.
  Compare two full idle intervals with at least two full loaded intervals.
  For example, on the **operator's** Builder connection, run the following
  once using the test container name. Confirm the timed process exits.

```sh
docker exec busybox-sample timeout -s KILL 55 sh -c 'while :; do :; done'
```

- Match Web and API by run, site and snapshot sequence. Confirm the loaded
  readings move toward 100% of one CPU and that the time intervals agree
  with the observer. Allow for different sampling boundaries. Runner has
  unknown container CPU. Host load, free CPU and memory, storage availability
  and GPU readings remain unknown. Check the labels for an actual zero.
- At 360 CSS px use the keyboard to select Runner, open the details,
  check the defaults, select Development and then edit CPU to 1. Compare
  both clients with the same settings. Expect (1, 1024), (2, 2048) and
  (1, 2048) in logical CPUs and MiB. Verify the focus survives a poll.
  Check Private on defaults. Expect only `guestRouteMissing`.
- Choose Builder and check Development. Disconnect only its dedicated Unix
  route. After the first failed poll, verify **Offline** and an aging last
  snapshot. Both clients must return only `offline`. Check Runner explicitly
  using the same settings. Expect `compatible: true` with 2 CPU and 2048 MiB.
  Restore the Builder route. Verify a fresh snapshot there, Runner still
  selected and the next explicit API check still addressed to Runner.
- On a **simulator** serving verified info, set `NCPU` to 1 with ample
  memory, then 2 with `MemTotal` set to 1073741824. Defaults must pass in
  both clients. Development must fail only with `cpuExceedsTotal`, then
  only with `memoryExceedsTotal`. Delay an info reply beyond five seconds,
  then supply a different Engine ID. Confirm **Offline**, then **Unverified**
  and no stats for an untrusted Engine. Restore the expected ID. Check that
  only a fresh verified reply recovers the site.
- Block list access with a test 503. Confirm the cards and result disappear.
  Restore access and use **Retry**. Repeat and sign out directly. On two
  visible tabs, return persistent 401 only on the list. After storage events
  settle, confirm no further polling or marker rotation until manual retry.
  The Web tests also cover delayed checks, local expiry, 400 and 409,
  tab hiding, page restoration and readmission.

### Reconcile and stop

On all three Engines repeat the independent inventory. Only the operator's
temporary CPU work should have occurred. Confirm no new or changed resources,
no unauthorized requests and no reservation. Stop the Hub and compare
`inspect`, the three exact lookups and the access audit. Restart and check
the same bindings, a new run ID and fresh observations. Stop the test Hub
and relays, revoke test credentials and retire only the dedicated test
resources after reconciliation.

## Environment files

`make test app=hub` covers the HTTP contract, request validation and
authorization precedence, `envalley-reader` Linux boundary checks, mock SSH
failure injections, capacity limits, first-write pause (`0` OS bytes sent) and
held-tail revocation, write-stall / cumulative deadlines, and shutdown audit
latches.

For an autonomous end-to-end stand against real OpenSSH inside a disposable
Debian 12 guest container and Debian 12 Nginx 1.22.1 TLS proxy:

1. Run `make build` first so `apps/web/dist` is present for `apps/hub/build.rs`.
   Then build release guest helpers (`target/release/envalley-reader`,
   `target/release/envalley-shell`) and the `#[ignore]` autonomous stand runner
   (`target/debug/deps/file_stand-*`) without changing `dist/envalley-hub`:
   `make exec app=hub write=1 command='sh -c "cargo build --release --locked --offline --bin envalley-reader --bin envalley-shell && cargo test --locked --offline --test file_stand --no-run"'`
   followed by `make setup`. Check `readelf -d` on both guest binaries for
   standard Linux system libraries only.
2. Validate the [Nginx configuration](access.md#network-access) on Debian 12
   with `nginx -t`.
3. Initialize a disposable store with `dist/envalley-hub init`, prepare a
   disposable Debian 12 guest container with `openssh-server` (`UsePAM no`,
   unlocked pubkey-only `*` shadow entry for `dev`),
   `/usr/libexec/envalley-reader`, `/usr/libexec/envalley-shell` (as the
   non-root login shell listed in `/etc/shells`), an ephemeral per-boot Ed25519
   host key under `/run/sshd`, and `/etc/envalley/reader.json`:
   - `/etc` and `/etc/envalley` must be `root:root` with mode `0755` (no
     group/world write bits, traversable by `dev`).
   - `/etc/envalley/reader.json` must be a regular root-owned file (`nlink == 1`,
     `root:root` `0644` or `root:dev` `0640`, `<= 16 KiB`) with the exact JSON
     shape: `{"uid":1000,"gid":1000,"roots":{"work":"/home/dev"}}`.
   - Start the compiled `file_stand` test binary with
     `run_file_stand --ignored --exact --nocapture` behind the Debian 12 Nginx
     TLS proxy, setting `ENVALLEY_STAND_DATA_DIR`, `ENVALLEY_STAND_BIND`,
     `ENVALLEY_STAND_PUBLIC_ORIGIN`, `ENVALLEY_STAND_TARGETS_FILE`, and
     optional `ENVALLEY_STAND_READY_FILE`. `ENVALLEY_STAND_TARGETS_FILE` is a
     strict JSON object reloaded on file change or `SIGHUP`:
     `{"targets":[{"spaceId":"<32-hex>","environmentId":"<32-hex>","state":"running","generation":1,"instanceId":"<32-hex>","startMarker":"boot-1","address":"127.0.0.1:2222","osUser":"dev","hostKeyPath":"/path/host.pub","serviceKeyPath":"/path/svc.key","files":{"uid":1000,"roots":{"work":"/home/dev"}}}]}`
     (`state` is `"running"`, `"stopped"`, or `"unverified"`). Verify:
   - **Access and order:** anonymous `401` (`WWW-Authenticate: Bearer`), `405`
     with `Allow: POST`, session `membershipId` vs bearer omission, no-oracle
     `404` on absent/foreign environments, `probe` `200 unavailable` for
     stopped guests or disabled readers, and clean `access_events` attribution.
   - **Guest filesystem boundaries:** mixed entry kinds, `0`/`1`/`65535`/`65536`/`65537`-byte
     files, `4095`/`4096`-byte path limits, `4096`-entry and `1 MiB` list
     ceilings, multi-link regular files, `.bashrc`/`.pam_environment` bypass,
     execute-only (`0111`) roots, `ENOTDIR`, `0640` group checks, refusal of
     symlinks, FIFOs, and sockets, and nested mount points (`EXDEV`: listed in
     their parent as `"other"` without `size`, returning `422 unsupported_path`
     on direct `list`/`read`).
   - **Restarts and pinning:** restarting the container without rebuilding
     rotates the ephemeral host key; old bindings return `409 stale_target`,
     active transfers abort, stale host-key observations return `503` until
     reconciled, and restarting the Hub invalidates `bindingId` alone.
   - **Proxy completion and timeouts:** run the [independent Python client](access.md#read-environment-files-by-api)
     through Nginx TLS while injecting failures before length, stderr, at
     `N - 1`, after `N` before `exit-status`, on `N = 0`, and (pointing an
     entry in `ENVALLEY_STAND_TARGETS_FILE` at a fault-injecting SSH target,
     since stock `openssh-server` always sends `CHANNEL_CLOSE`) after `EOF` +
     `exit-status=0` before server `SSH_MSG_CHANNEL_CLOSE` in both orders.
     Confirm the client never publishes a truncated file, preserves JSON
     `504 source_timeout` on stalls beyond 30 seconds, and completes slow
     transfers under the per-step and 75-second cumulative deadlines.
   - **Budgets, cancellation and shutdown:** measure a 20-request control
     baseline (target <= 50 ms), stream 16 MiB and 128 MiB files (1 and 8
     concurrent slow readers) while issuing >= 100 control requests (p95 <= 1 s),
     confirm RSS plateaus within bounded user buffers, verify the 9th file
     request returns `503 unavailable` before target lookup, verify KEX and
     pre-close cancellation release slots within 5 seconds, and send `SIGTERM`
     during active transfers verifying single `stop` + `close` and clean
     `Store::inspect`.
   - **Revocation:** revoke a personal token, automation, session, membership
     (including readmission `M1 -> M2`), and target binding during partial
     writes, held 64 KiB tail, and pending opens while unrelated transfers
     finish intact.
4. Joint verification with managed workspace creation and terminal panels runs
   separately once those features are integrated into the same branch.

## Rebuild and failure checks

Use a single disposable checkout throughout, with no manual cache or build
directory cleanup. Keep DevKit development services stopped.

1. Run `make build` and start an independent copy A. Open the page with normal
   browser caching. Compare both IDs to a direct GET.
2. Change only the visible `Hub status` footer label in `apps/web/src/ClientApp.tsx`.
   Rebuild, stop A, then start copy B with the same store and origin. Reload
   the same tab normally. Verify the new label, unchanged store ID and new
   run ID against the API.
3. For each failure below, start with a successful B build and an executable
   at `dist/envalley-hub`. Introduce just that failure, run the command, and
   check a nonzero exit, its cause, absence of the output and an unchanged
   response from the independent copy B. Undo the single change and rebuild
   successfully before the next case.

| Fault | Commands to test separately | Expected failure |
| --- | --- | --- |
| Change the client import of `./api.js` to `./absent.js` | `make build`, `make check test build`, `make build app=hub` | Vite cannot resolve the import |
| Add `<link rel="stylesheet" href="/assets/index-87654321.css">` to the HTML head | `make build`, `make check test build` | Vite fails with `Unresolved Web asset` for the missing CSS file |
| Add a stylesheet in `apps/web/public/assets/index-12345678.css` and link to `/assets/index-12345678.css` from the HTML head | `make build`, `make check test build` | Vite rejects the unresolved URL even though the filename looks fingerprinted |
| Create `apps/web/src/mark.svg` containing `<svg/>` and reference it in `style.css` with `body { background-image: url("./mark.svg?no-inline"); }` | `make build`, `make check test build` | Vite emits a separate SVG. Embedding rejects this unlinked file |
| Fail the last DevKit snapshot | `make --trace build`, `make --trace check test build` | The component builds succeed but the final snapshot fails |

The Web build promotes Vite's runtime resolution warning to an error. When
changing Vite, also try a missing local file in CSS `url('/missing.svg')`
and in JS `new URL('./missing.svg', import.meta.url)`. Both should produce
`Unresolved Web asset`. The Rust tests feed an incomplete set of files directly
to the embedder, including a missing CSS file with a valid fingerprinted name.

To simulate the snapshot failure, prepend a temporary directory to `PATH` for that
invocation only. Put an executable named `sh` there with the following content.
Set `PROBE_COUNT` to a fresh absolute filename outside the checkout and
`FAIL_AT` to 1 for `build` or 3 for `check test build`. Verify from the trace
that the selected call belongs to the final `build` target.

```sh
#!/bin/sh
if [ "$1" = .devkit/runtime/devkit.sh ] && [ "$2" = snapshot ]; then
  echo x >> "$PROBE_COUNT"
  if [ "$(wc -l < "$PROBE_COUNT")" -eq "$FAIL_AT" ]; then
    echo "Simulated snapshot failure" >&2
    exit 86
  fi
fi
exec /bin/sh "$@"
```

After recovery, run `make --trace build app=web`. Confirm there is no Cargo
build and the installed executable keeps its checksum, inode and timestamp.

## Two development stands

Use two separate sibling Worktrunk checkouts at the same commit, with
independent archives and synthetic stores. Follow the [development
instructions](../README.md#daily-development) in each tree. Before starting,
write each leased Web origin to that tree's `.local-data/web-origin`. Run
`make up app=web` in one and `make up` in the other. Compare the actual
ports with `make info json=1`.

- Inspect both Hub containers with `docker inspect`. Verify matching non-root
  UIDs, distinct loopback ports and independent writable data mounts. Check
  each Web container has an empty tmpfs at `/workspace/.local-data`. Confirm
  that neither the database nor `installation.json` is visible there.
- Open both **localhost Web** URLs in the same browser profile. Sign in with
  distinct logins. Compare each footer with the direct Hub and Vite-proxied
  status. Expect different store IDs. Verify that Host and Origin on each
  sign-in match the leased Web address at the Hub. Inspect only those two
  header values. A mismatched Host or Origin must fail. Signing out of
  one installation must leave the other session active.
- Restart only the first stand. Its store ID must persist and its run ID
  must change. Both IDs on the second stand must remain unchanged.
- Stop disposable stands with `make down cleanup=1`. Verify stopped services,
  released ports and both stopped stores before removing disposable trees.
