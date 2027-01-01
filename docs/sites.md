# Choose a Docker site

A site is one existing Docker Engine made available in one space. Every
member of a shared space can compare its sites. Personal sites are visible
only to their owner and that person's tokens for the space. The installation
administrator needs a current grant too.

## Register a site

Work on a stopped Hub as the local installation owner. Prepare Docker
independently. The Hub reads Engine API v1.53 over a trusted Unix socket
or HTTPS with mutual TLS. It never uses the active Docker context, environment
proxies, redirects or version negotiation.

1. Choose the space and copy its full ID from the Web page or the
   [spaces API](access.md#independent-api-client). Confirm the machine is
   external to this Hub's management. An independently managed VM is fine.
   Never register a guest managed by this Hub. The operator must verify
   placement. An address alone cannot establish that relationship.
2. On the intended machine use a trusted connection to get the full,
   case-sensitive Engine ID with `docker info --format '{{.ID}}'`. Confirm
   the Hub's route leads to that installation. Do not use a load balancer
   between Engines. Installations with cloned IDs cannot be distinguished.
3. Give this installation a private connection profile. The profile name
   starts with a lowercase ASCII letter and contains up to 48 lowercase
   ASCII letters, digits and hyphens. The data directory, `connections` and
   each profile directory need mode 0700 and the same owner. Files must be
   regular, single-link, mode 0600. No symlinks or separate mounts inside
   the profile tree. Keep credentials, paths and IDs private. Never pass
   keys in command arguments or expose the socket to the Web service.

**Docker access is powerful.** Anyone with control of the socket or client key
may gain control of the host. Use a dedicated credential and protect backups.
Other Docker clients can keep working. Never substitute an object with the
same exact service identifier between the last check inside Docker and
the next modifying call, including while the check response is in transit.
Such a substitution can expose another container's disks or destroy the
wrong volume. This build only reads from Docker.

### Connection files

For a local test with an independently verified socket, run these commands
from the directory containing the executable. Use a fresh profile name and
an existing `hub-data` directory. The script calls Docker only for operator
setup. Its failure leaves the Hub unchanged.

```sh
umask 077
mkdir -p hub-data/connections
mkdir hub-data/connections/builder
python3 - <<'PY'
import json
import subprocess

socket = "/var/run/docker.sock"
engine = subprocess.check_output(
    ["docker", "--host", "unix://" + socket, "info", "--format", "{{.ID}}"],
    text=True,
).removesuffix("\n")
if not engine:
    raise SystemExit("Missing Engine identity")
with open("hub-data/connections/builder/connection.json", "x") as f:
    json.dump(dict(transport="unix", socket=socket, expectedEngineId=engine,
                   guestRouteProvided=False), f)
PY
```

Set `guestRouteProvided` to true only if the operator provides a route from
the Hub to future guests. False allows comparison and blocks a positive
check. True cannot confirm login readiness.

For a network site, follow Docker's [mutual TLS instructions](https://docs.docker.com/engine/security/protect-access/).
Require `tlsverify` on the daemon and confirm it refuses a client without
a valid certificate. Place the trusted server CA bundle `ca.pem`, client
certificate chain `cert.pem` and matching private key `key.pem` next to
`connection.json`, each at most 1 MiB. Use the server name or IP covered by
the certificate. The origin may contain a port and a trailing slash. Paths,
user information, queries and fragments are forbidden. The Hub verifies
the server and requires a fresh handshake with client authentication. Only
the operator can confirm that the daemon enforces that policy for other
clients too.

Use this form in place of the Unix configuration. Substitute the actual
origin and independently verified ID in the private file.

```json
{
  "transport": "https",
  "origin": "https://engine.example.test:2376",
  "expectedEngineId": "example-daemon",
  "guestRouteProvided": true
}
```

Both forms optionally accept `statsContainerId`. Set it to one full 64-character
lowercase hex ID only with explicit permission to share that container's
CPU usage with this space. Obtain it via `docker inspect --type container
--format '{{.Id}}' NAME` on the intended Engine. Omit the field for no
container requests. The Hub never lists containers. Connection JSON and
operator input each accept one object up to 16 KiB, without duplicate or
unknown fields. Supply command input over private standard input through EOF.

### Bind and reconcile

After stopping the Hub, replace the sample space ID. `placement` explicitly
confirms the external machine. The name is a public label in that space.
Names can repeat. The returned site ID identifies the immutable binding.

```sh
./envalley-hub register-site hub-data <<'JSON'
{"spaceId":"0123456789abcdef0123456789abcdef","name":"Builder","profile":"builder","placement":"external"}
JSON
```

Exit 0 prints the site and space IDs. A profile and a verified Engine can
each be registered only once in the entire installation. Losing contact
does not release either binding. A failed command exits 1. **If a reply
is missing or incomplete, check the exact pair before retrying**.

```sh
./envalley-hub inspect hub-data --site <<'JSON'
{"spaceId":"0123456789abcdef0123456789abcdef","profile":"builder"}
JSON
```

Exit 0 reports the pair of IDs or `not_registered` for this space and
profile, even if the files have gone away. Exit 2 means inspection only.
Exit 1 includes a busy installation or incomplete output. Neither failure
establishes absence. Preserve the installation and resolve the error first.
Ordinary `inspect` shows all site and space IDs on a consistent installation.
Neither command contacts Docker.

Restart `serve`. Unregistered profiles are ignored. To renew credentials,
stop the Hub, replace the private files for the **same Engine**, then restart.
Do not edit files during service. A missing profile, wrong identity or failed
trust check blocks only that site. There is no reassignment or automatic
failover.

## Read the observations

Each registered site has one independent 15-second polling cycle shared
by all readers. A cycle has five seconds including up to two seconds for
optional stats on the same connection. The first cycle begins at startup.
Only the latest verified snapshot remains in memory. Restarting clears
observations and restarts the counters. Compare sequence numbers within
one run and site. A failed attempt advances the site's sequence but keeps
the previous snapshot and its original times.

- **Pending** means no result yet. **Offline** indicates lost contact.
  **Unverified** means the Hub could not trust the connection or the reply.
  Neither failure establishes the loss of a container or data.
- **Online** requires confirmed info younger than 45 seconds. With no
  newer result it becomes **Stale**. A known failure blocks immediately.
  Outside Online every retained reading is stale. Age is measured since
  receipt by the Hub, including sleep. A new success replaces the snapshot
  completely, including missing fields.
- Engine CPU and memory totals describe visible capacity. Free host CPU
  and memory, host load, free storage, GPU presence and assignable GPU count
  remain unknown. Unknown is represented by `null`, distinct from zero.
- Container CPU requires two consecutive Linux readings from the authorized
  container. The percentage is 100 times the increase in CPU nanoseconds
  divided by elapsed nanoseconds between the two Docker timestamps. One
  fully occupied logical CPU is 100%. The result can exceed 100%. The
  endpoint of that interval is `measuredAt`. A missing measurement breaks
  the interval without making the Engine offline.

## Check a selection in the browser

1. Open a space. **Sites** follows the space and actor IDs. Each card shows
   one Engine. Use the site ID to distinguish repeated names. Expand
   **Capabilities and measurements** for the operator's route declaration,
   Engine limit support, measurement times and unavailable readings.
2. Select a site, including an offline one, to inspect the proposed settings.
   Expand **Image, limits, storage and access** to review the pinned image and
   prerequisites. The release digest identifies the description and preset.
   **Defaults** sets 1 CPU and 1024 MiB. **Development** sets 2 CPU and
   2048 MiB. Either limit can then be edited. Switching presets resets both.
3. Choose **Check selection**. Compare the selected ID, effective limits,
   observation and result. If the site loses contact, check its last known
   readings and their age. Choose another site explicitly or wait for fresh
   information. Changing the site keeps your settings. A new observation
   invalidates a previous check. Recovery never switches the target.

The visible panel checks the Hub every 15 seconds. If the Hub cannot verify
access, it hides the cards and result. Use **Retry**. Token management and
sign-out remain independent. **Refresh** can restore an unsent selection
within the same tab, after rechecking the same session, run, membership,
site and release. A full browser reload clears the selection.

## Check a selection by API

Save this Python 3 example as a file and run it from an interactive terminal.
Use a personal or automation token for the desired space. Set `origin` to
the Hub's exact public origin. Use HTTPS beyond a trusted local machine.
The example requires an explicit ID and submits a development preset with
the CPU limit edited to one. The response includes both effective settings.

```python
import getpass
import http.client
import json
from urllib.parse import urlsplit

origin = "http://localhost:8080"
url = urlsplit(origin)
connection = (http.client.HTTPSConnection if url.scheme == "https"
              else http.client.HTTPConnection)(url.hostname, url.port, timeout=10)
token = getpass.getpass("Space token: ")

def call(path, body=None):
    headers = {"Authorization": "Bearer " + token}
    if body is not None:
        headers.update({"Origin": origin, "X-Envalley-Request": "1",
                        "Content-Type": "application/json"})
    connection.request("GET" if body is None else "POST", "/api" + path,
                       None if body is None else json.dumps(body), headers)
    response = connection.getresponse()
    data = json.load(response)
    if response.status != 200:
        raise SystemExit(f"HTTP {response.status} {data['error']}")
    return data

try:
    space, = call("/spaces")["items"]
    path = "/spaces/" + space["id"] + "/sites"
    fleet = call(path)
    connection.close()  # Reconnect after the user chooses a site.
    print(json.dumps(fleet, indent=2))
    selected = input("Site ID: ")
    if selected not in {site["id"] for site in fleet["items"]}:
        raise SystemExit("Choose a site in this space")
    result = call(path + "/" + selected + "/validate", {
        "releaseId": fleet["release"]["releaseId"],
        "presetId": fleet["preset"]["id"],
        "parameters": {"cpu": 1},
    })
    print(json.dumps(result, indent=2))
finally:
    connection.close()
```

For defaults use `"presetId": None` and `"parameters": {}` in Python.
The JSON request sends `null` for `presetId`. With a preset
the explicit parameters override only the fields supplied. Use integer
literals from `release.parameters`. Browser sessions also send their
current `membershipId`, CSRF token and cookie. A bearer request must
omit those fields and include the two POST headers shown above.

A 200 response may report `compatible: false`. Check the blockers before
acting. The list shows blockers for release defaults. The POST checks the
effective settings. A 409 `release_changed` requires a fresh list and
explicit choice. A 404 can mean a hidden site, wrong space or former
membership. A Hub communication error cannot establish an Engine outage.
See the [HTTP contract](openapi.yaml) for all fields and responses.

Validation never contacts Docker, prepares a guest, reserves capacity
or creates resources. An online site can still lack the required platform,
limits, totals or route. Even a positive decision applies only to the
checked observation. The base image by itself provides no prepared guest
service or verified access.
