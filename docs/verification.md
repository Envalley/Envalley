# Verify a Hub build

Use a clean checkout, disposable stores and the [pinned archive](../README.md#prepare-unica-first).
Keep test executables outside the checkout. Record the commit with `git rev-parse HEAD`.
The automated tests use temporary directories, real subprocesses and loopback
sockets. The following checks cover the installation and the build workflow.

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

Copy the executable alone to a clean Debian 12 x86-64 system. As a non-root
user in a writable directory, unset `HOST` and `PORT`. Run `./envalley-hub init data`
once and `./envalley-hub serve data`. Verify the only listener for that process
is `127.0.0.1:8080`. Keep that Hub running and use another terminal for
the following requests.

```sh
origin=http://127.0.0.1:8080
curl -i "$origin/api/status"
curl -i -H 'Accept: text/html' "$origin/api/absent"
curl -i "$origin/assets/missing.js"
curl -i -X POST "$origin/api/status"
curl -i -H 'Origin: http://localhost:9000' "$origin/api/status"
```

Expect a pair of IDs, a JSON 404, a Web 404 without HTML, a JSON 405 with
`Allow: GET, HEAD` and no `Access-Control-Allow-Origin`. In a browser, check
that both IDs match the direct response. At 360 CSS pixels both must remain
readable and selectable without horizontal scrolling. Check for the
`frost-light` theme, successfully loaded JS and CSS and no external requests.
In a separate browser test, block the API request and reload. Remove the
block and activate **Retry** with the keyboard. Expect one new request and
the connected state.

With the first process idle, run `PORT=0 timeout 2 ./envalley-hub serve data`.
Expect exit 1 with a store ownership error before the timeout. The original
process must return both original values. Repeat via a symlink to the
directory. After SIGINT, SIGTERM and SIGKILL, wait for the owner to exit,
restart and compare IDs. Only the run ID should change. Use only the PID
of your own test process. After shutdown, an independent SQLite reader
should see that same store ID in `SELECT store_id FROM hub_metadata WHERE id=1`.

With the previous owner stopped, run `PORT=0 ./envalley-hub serve data`.
Check the printed port against the bound socket. Set `origin` to the new URL
and run `curl -i "$origin/api/status"`. Expect the same store ID and a new run ID.
Stop this Hub and wait for it to exit.

For the output tests, set `PORT` to a known free loopback port and poll the
API directly. Connect stdout to a pipe whose reader stays open without
draining it. Fill the pipe before startup and, in a separate run, after the
address appears.
Check that GET works, both SIGINT and SIGTERM allow a clean exit on their
respective runs, and the next Hub can reopen the store.

With the same full pipe on stdout and stderr, run `init` on a new path.
Expect exit 0 within two seconds and a store that opens successfully.
While its owner is idle, run a second `serve` with `PORT=0` and both outputs
on the full pipe. Expect exit 1 within two seconds, with unchanged IDs from
the owner. Keep the reader open without draining the pipe until each exit.

In a disposable container, bind the complete test directory at two paths.
Start the Hub on the first path and verify that the second reports a busy
store. Also bind just its `hub.sqlite3` into a separate empty directory.
Opening that directory must fail with a mount error before readiness. Repeat
the individual mount check for each of `hub.sqlite3-wal`, `hub.sqlite3-shm`
and `hub.sqlite3-journal` on a stopped test store using a disposable marker
file as the source. Its contents must stay intact.

`make test app=hub` also interrupts initialization before and after commit,
compares the main file alone to the complete WAL store, holds a request open
during shutdown and checks rejected stores for unintended changes.

## Rebuild and failure checks

Use a single disposable checkout throughout, with no manual cache or build
directory cleanup. Keep DevKit development services stopped.

1. Run `make build` and start an independent copy A. Open the page with normal
   browser caching. Compare both IDs to a direct GET.
2. Change only the visible `Hub status` heading in `apps/web/src/ClientApp.tsx`.
   Rebuild, stop A, then start copy B with the same store and origin. Reload
   the same tab normally. Verify the new heading, unchanged store ID and new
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

Create two non-overlapping sibling Worktrunk checkouts at the same commit.
Follow the [development instructions](../README.md#daily-development) in each
with independent archive copies and stores. Start one with `make up app=web`
and the other with `make up`. Use `make info json=1` to find the service IDs
and loopback URLs.

- Inspect both Hub containers with `docker inspect`. Verify matching non-root
  UIDs, distinct host ports and distinct writable data mounts. Inspect each
  Web container for the empty tmpfs at `/workspace/.local-data`. Confirm
  `docker exec "$WEB_ID" test ! -f /workspace/.local-data/hub.sqlite3` succeeds.
- Compare each browser result with the direct Hub and Vite-proxied responses.
  Repeat the Origin header check against Vite. Expect different store IDs.
- Stop and restart only the first stand. Its store ID must persist and its
  run ID must change. Both IDs on the second stand must remain unchanged.
- Stop both with `make down cleanup=1`. Confirm stopped services and released
  ports with `make info json=1`. Verify both stores before removing disposable
  trees.
