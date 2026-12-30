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
