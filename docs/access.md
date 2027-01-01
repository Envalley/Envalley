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
with POST on `/api/spaces/{spaceId}/sites/{siteId}/validate`. Include the
exact `Origin` and `X-Envalley-Request: 1` on that POST. Requests for another space return
`404`. Use the bearer token alone. Sending it alongside this installation's
session cookie gives `400`.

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

Use a dedicated Nginx server in the `http` context. This example keeps the
canonical Host and browser Origin, removes forwarding hints, disables proxy
caching and avoids writing request details to proxy logs. Keep request
tracing and body capture disabled at every hop. Keep the Hub's own operator
diagnostics available. See the [Nginx proxy module](https://nginx.org/en/docs/http/ngx_http_proxy_module.html)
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
    error_page 413 = @too_large;
    if ($http_host != "hub.example.test") { return 421; }

    location @too_large {
        default_type application/json;
        add_header Cache-Control no-store always;
        return 413 '{"error":"payload_too_large"}';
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

Check the configuration with `nginx -t`. Open the HTTPS address in a new
profile. Confirm that sign-in works and that a freshly created invitation
opens on that same public origin in a second profile. The Hub builds links
from its configured origin. Changing forwarded headers cannot select another
installation address.
