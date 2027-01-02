# Sharing access

Start with the [local installation](../README.md#run-the-hub). Every person
has a permanent actor ID and a private personal space. A person's Web
session, personal API tokens and registered SSH keys refer to that same
actor. A shared space can have many members. The Hub checks the target
space and the current grant for each request.

## Add a teammate

1. As the administrator, open **Manage spaces**, enter a space name and
   select **Create space**. You become its first member.
2. Agree on a login with the new person. Under **Members**, enter that login
   and choose **Invite new**. Send the one-time link privately. Anyone who
   obtains a live link can claim that login. Cancel it if delivery is in doubt.
3. The recipient opens the link in a signed-out browser, chooses a password
   and signs in. The link reserves the login for 24 hours, works once and
   grants membership in that shared space. The invitation code travels in
   the URL fragment. The page clears it from the address bar before sign-up.
4. For another space, enter the same login and choose **Add existing**.
   Both people can select the same space under **Your spaces** and compare
   its ID. Each sees only their own personal space.

**Remove** ends that membership and its personal tokens. Other spaces,
registered keys and independent automations keep working. You can remove
yourself or the last member. The administrator retains management access
and may explicitly add themselves back. Rejoining creates a fresh membership.
Old tokens and pending openings cannot follow the person into it.

## Choose a credential

| Need | Where to act | Lifetime and scope |
| --- | --- | --- |
| Interactive access | **Sign in** | One server session, up to 12 hours. Sign out ends it. Restart ends all sessions. |
| Read an API as yourself | Select a space, then **Create token** | One current membership, until removal or revocation. Manage all your tokens under **Account**. |
| Give a job its own identity | **Manage spaces** → choose a team → **Create automation** | One shared space, independent of the issuer. Revoke the automation to end its access. |
| Register an SSH public key | **Account** → **Add key** | One person. Supply a single OpenSSH `ssh-ed25519` public key line. The comment is discarded. Removing and registering a key again creates a fresh registration. |

The Hub has no SSH listener. Registering a key does not prove possession.
The paired-stream tests verify signatures on fresh messages before using the
registration. Never supply a private key to the Web page.

Token values and invitation links are shown only on creation. Copy them
directly to their intended private destination. Switching views or sessions
hides the value. Treat clipboard contents as sensitive. If a response is
lost, refresh the list, cancel or revoke any unwanted grant and create a
replacement explicitly. A name can be reused after revocation.

### Independent API client

For a local test, select a shared space, create a personal token in it, save
this example as a Python 3 script and run it from an interactive terminal.
Paste the token at the hidden prompt. The script prints only the actor kind,
actor ID and space ID. For network use, replace the connection with
`http.client.HTTPSConnection("hub.example.test", timeout=5)` using your trusted
host. Keep certificate verification enabled.

```python
import getpass
import http.client
import json

conn = http.client.HTTPConnection("localhost", 8080, timeout=5)
token = getpass.getpass("API token: ")

def read(path):
    conn.request("GET", "/api" + path, headers={"Authorization": "Bearer " + token})
    response = conn.getresponse()
    data = json.load(response)
    if response.status != 200:
        raise SystemExit(f"HTTP {response.status} {data['error']}")
    return data

try:
    person = read("/me")
    space, = read("/spaces")["items"]
    assert space == read("/spaces/" + space["id"])
    print(person["kind"], person["actorId"], space["id"])
finally:
    conn.close()
```

Compare the two IDs with the Web page. Try again with an automation token from
the same shared space. The space ID stays the same and the actor changes. After
revocation the same request returns `401`. These tokens support GET and HEAD
on `/api/me`, `/api/spaces`, `/api/spaces/{spaceId}` and
`/api/spaces/{spaceId}/sites`. They can also [check a selection](sites.md#check-a-selection-by-api)
with POST on `/api/spaces/{spaceId}/sites/{siteId}/validate` and read files
from a prepared environment with POST on
`/api/spaces/{spaceId}/environments/{environmentId}/files/probe`, `/list` and
`/read`. Include the exact `Origin` and `X-Envalley-Request: 1` on those POST
requests. Requests for another space return `404`. Use the bearer token alone.
Sending it alongside this installation's session cookie gives `400`.

### Read environment files by API

To list and download files from a prepared environment, use a personal or
automation token for its space. Call `POST .../files/probe` first to obtain the
current `binding` and allowed `roots`, then pass that exact `binding` to
`POST .../files/list` and `POST .../files/read`. Relative Linux paths and entry
names travel in canonical unpadded base64url (`pathB64`, `nameB64`), up to 4095
decoded bytes for paths (255 bytes per path segment or entry name).

Clients must follow [RFC 9112 section 8](https://www.rfc-editor.org/rfc/rfc9112#section-8):
require HTTP `200`, the expected `Content-Type`, one canonical `Content-Length`,
no `Transfer-Encoding` or `Content-Encoding`, and independently verify that the
received byte count equals `Content-Length` before publishing the downloaded
file. Python's `http.client.HTTPResponse.read(65536)` returns `b""` on a
premature EOF without raising `IncompleteRead`, so checking `received == length`
is mandatory. Do not follow redirects or retry automatically.

```python
import base64
import getpass
import http.client
import json
import os
import tempfile

ORIGIN = "https://hub.example.test"
HOST = "hub.example.test"
SPACE_ID = "0123456789abcdef0123456789abcdef"
ENVIRONMENT_ID = "fedcba9876543210fedcba9876543210"
TARGET_FILE = b"hello.txt"
DEST_PATH = "./hello.txt"

token = getpass.getpass("API token: ")
headers = {
    "Authorization": "Bearer " + token,
    "Origin": ORIGIN,
    "X-Envalley-Request": "1",
    "Content-Type": "application/json",
}
base = f"/api/spaces/{SPACE_ID}/environments/{ENVIRONMENT_ID}/files"


def b64url(raw: bytes) -> str:
    if len(raw) > 4095:
        raise SystemExit("path exceeds 4095 bytes")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def parse_length(resp: http.client.HTTPResponse) -> int:
    if resp.getheader("Transfer-Encoding") is not None:
        raise SystemExit("unexpected Transfer-Encoding")
    if resp.getheader("Content-Encoding") is not None:
        raise SystemExit("unexpected Content-Encoding")
    values = resp.headers.get_all("Content-Length") or []
    if len(values) != 1:
        raise SystemExit("missing or duplicate Content-Length")
    raw = values[0].strip()
    if raw != "0" and (not (raw.isascii() and raw.isdigit()) or raw.startswith("0")):
        raise SystemExit("invalid Content-Length")
    return int(raw)


def read_error(resp: http.client.HTTPResponse) -> str:
    raw = resp.read(16384)
    try:
        err = json.loads(raw.decode("utf-8"))
        if isinstance(err, dict) and "error" in err:
            return f"HTTP {resp.status} {err['error']}"
    except (UnicodeDecodeError, json.JSONDecodeError):
        pass
    return f"HTTP {resp.status}"


def post_json(path: str, payload: dict) -> dict:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    conn = http.client.HTTPSConnection(HOST, timeout=150)
    try:
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        if resp.status != 200:
            raise SystemExit(read_error(resp))
        if resp.getheader("Content-Type") != "application/json":
            raise SystemExit("unexpected Content-Type")
        expected = parse_length(resp)
        if expected > 1_048_576:
            raise SystemExit("JSON response exceeds 1 MiB limit")
        chunks = []
        received = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            received += len(chunk)
            if received > expected:
                raise SystemExit("response exceeded Content-Length")
            chunks.append(chunk)
        if received != expected:
            raise SystemExit("truncated JSON response")
        return json.loads(b"".join(chunks).decode("utf-8"))
    finally:
        conn.close()


probe = post_json(f"{base}/probe", {})
if probe["state"] != "prepared":
    raise SystemExit(f"unavailable: {probe['reason']}")
binding = probe["binding"]
root_id = probe["roots"][0]["id"]

listing = post_json(
    f"{base}/list",
    {"binding": binding, "rootId": root_id, "pathB64": ""},
)
print(f"entries: {len(listing['items'])}")

req_body = json.dumps(
    {"binding": binding, "rootId": root_id, "pathB64": b64url(TARGET_FILE)},
    separators=(",", ":"),
).encode("utf-8")
conn = http.client.HTTPSConnection(HOST, timeout=150)
tmp_path = None
try:
    conn.request("POST", f"{base}/read", body=req_body, headers=headers)
    resp = conn.getresponse()
    if resp.status != 200:
        raise SystemExit(read_error(resp))
    if resp.getheader("Content-Type") != "application/octet-stream":
        raise SystemExit("unexpected Content-Type")
    expected = parse_length(resp)
    parent = os.path.dirname(os.path.abspath(DEST_PATH))
    fd, tmp_path = tempfile.mkstemp(prefix=".envalley-", dir=parent)
    received = 0
    with os.fdopen(fd, "wb") as out:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            received += len(chunk)
            if received > expected:
                raise SystemExit("response exceeded Content-Length")
            out.write(chunk)
    if received != expected:
        raise SystemExit(f"truncated file: {received} != {expected}")
    os.replace(tmp_path, DEST_PATH)
    tmp_path = None
finally:
    conn.close()
    if tmp_path is not None:
        os.unlink(tmp_path)
```

### Browser requests

See [OpenAPI](openapi.yaml) for all operations. The page uses a single origin,
a host-only `Secure`, `HttpOnly`, `SameSite=Lax` cookie named
`__Host-envalley-<storeId>` and an in-memory CSRF token. Use `GET /api/session`
to establish the current context. Send `X-CSRF-Token` with that cookie on
other private reads and session changes. Every POST, PUT and DELETE, including
sign-in and accepting an invitation, requires the exact `Origin` and `X-Envalley-Request: 1`.
For sign-in and invitation acceptance, also send `X-Envalley-Store` once
with the `storeId` from the form's `GET /api/status` response. A missing,
repeated or mismatched ID gives `403 forbidden`. If the installation changed,
review its identity before submitting a fresh form.

Send JSON objects up to 16 KiB on POST and PUT. Do not send request bodies
on other methods. Complete the body within 30 seconds. Keep the clock on
the proxy synchronized with the Hub and preserve the Hub's `Date` header.
The browser schedules a fresh check using the difference between `expiresAt`
and `Date`, even when the client clock differs. Turning back the Hub clock
cannot extend a session past 12 hours of elapsed time.

The Hub uses Linux TCP user timeouts to release sockets with unacknowledged
writes or a closed receive window. An accepted database operation can finish
after its client disconnects. Check the current state before retrying.

For example, after signing in, use `GET /api/admin/spaces/{spaceId}/access`
to read the current revision. If it is 4, the body for
`POST /api/admin/spaces/{spaceId}/members` for an existing account can be

```json
{"login":"west","revision":4}
```

A stale revision gives `409 stale_access`. Read the list again and review
the change. When removing a member, address the exact `membershipId` in
`DELETE /api/admin/spaces/{spaceId}/members/{membershipId}`. A successful
`204` means the Hub has stopped issuing access and transferring new data
under that grant. It cannot retract bytes already accepted by the transport
or establish the state of a remote program.

If a reply is lost, look for the **original ID** in the current authoritative
list. Its absence confirms only that the grant is no longer active. If it is
present, review the intended action again. If the check fails, the outcome
is unknown. Do not repeat a change by name. After a lost password-change
reply, verify by explicitly signing in with the intended password. A missing
session alone does not establish that the password changed.

## Network access

Use a dedicated DNS name and a certificate trusted by both browsers.
Keep the Hub on a private loopback socket. Only the TLS proxy should be
reachable from clients. For the example below, substitute the same public
hostname everywhere. The origin has no path or trailing slash. Include a
nonstandard public port in both the origin and the Host comparison if needed.

```sh
ENVALLEY_PUBLIC_ORIGIN=https://hub.example.test HOST=127.0.0.1 PORT=8080 \
  ./envalley-hub serve ./hub-data
```

Use a dedicated Nginx server in the `http` context (tested with Nginx 1.22.1 on
Debian 12). Keep HTTP/1.1 on TLS (`listen 443 ssl;` without `http2`). This
example keeps the canonical Host and browser Origin, removes forwarding hints,
disables proxy caching, buffering and response transformations on file routes,
and avoids writing request details to proxy logs. Keep request tracing and body
capture disabled at every hop. Keep the Hub's own operator diagnostics
available. See the [Nginx proxy module](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)
and [log module](https://nginx.org/en/docs/http/ngx_http_log_module.html).

```nginx
server {
    listen 443 ssl;
    server_name hub.example.test;
    ssl_certificate     /etc/nginx/tls/hub.crt;
    ssl_certificate_key /etc/nginx/tls/hub.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    access_log off;
    error_log /dev/null crit;
    client_max_body_size 32k;
    client_body_buffer_size 32k;
    send_timeout 60s;
    error_page 413 = @too_large;
    if ($http_host != "hub.example.test") { return 421; }

    location @too_large {
        default_type application/json;
        add_header Cache-Control no-store always;
        return 413 '{"error":"payload_too_large"}';
    }

    location ~ "^/api/spaces/[0-9a-f]{32}/environments/[0-9a-f]{32}/files/(probe|list|read)$" {
        proxy_pass http://127.0.0.1:8080;
        proxy_pass_header Date;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header Connection "";
        proxy_set_header Forwarded "";
        proxy_set_header X-Forwarded-For "";
        proxy_set_header X-Forwarded-Host "";
        proxy_set_header X-Forwarded-Port "";
        proxy_set_header X-Forwarded-Proto "";
        proxy_set_header X-Real-IP "";
        proxy_set_header Accept-Encoding "";
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_cache off;
        proxy_next_upstream off;
        proxy_intercept_errors off;
        proxy_ignore_client_abort off;
        gzip off;
        ssi off;
        charset off;
        proxy_read_timeout 120s;
        send_timeout 60s;
    }

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_pass_header Date;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header Connection "";
        proxy_set_header Forwarded "";
        proxy_set_header X-Forwarded-For "";
        proxy_set_header X-Forwarded-Host "";
        proxy_set_header X-Forwarded-Port "";
        proxy_set_header X-Forwarded-Proto "";
        proxy_set_header X-Real-IP "";
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_cache off;
    }
}
```

Check the configuration with `nginx -t`. Verify that file downloads through the
proxy preserve the Hub's exact `Content-Length`, pass JSON error bodies
unchanged, never compress responses, and never complete when the Hub aborts a
transfer before the final byte. Open the HTTPS address in a new profile.
Confirm that sign-in works and that a freshly created invitation opens on that
same public origin in a second profile. The Hub builds links from its
configured origin. Changing forwarded headers cannot select another
installation address.
