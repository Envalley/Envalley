use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::map_response,
    response::{IntoResponse, Response},
    routing::{MethodFilter, MethodRouter, on},
};
use serde::de::DeserializeOwned;
use serde_json::json;

use crate::{
    Hub,
    access::{
        Access,
        contract::{self as api, *},
    },
    security::Purpose,
};

const SESSION: &str = "/api/session";
const ACCEPT_INVITATION: &str = "/api/invitations/accept";
const COOKIE_PREFIX: &str = "__Host-envalley-";

#[derive(Clone)]
struct App {
    access: Access,
    origin: String,
    store_id: String,
}

struct Input<'a> {
    path: &'a str,
    bytes: &'a [u8],
}

impl Input<'_> {
    fn json<T: DeserializeOwned>(&self) -> Result<T> {
        // Serde structs also accept positional sequences. This API only
        // admits objects and decodes directly to reject duplicate fields.
        let text = std::str::from_utf8(self.bytes).map_err(|_| BAD_REQUEST)?;
        if text.trim_ascii_start().as_bytes().first() != Some(&b'{') {
            return Err(BAD_REQUEST);
        }
        serde_json::from_str(text).map_err(|_| BAD_REQUEST)
    }

    fn id(&self) -> String {
        self.path.rsplit('/').next().unwrap().to_owned()
    }

    fn team(&self, change: Team) -> Command {
        let id = self.path.split('/').nth(4).unwrap().to_owned();
        Command::Team(id, change)
    }
}

type Parse = fn(&Input<'_>) -> Result<Command>;

fn route(method: MethodFilter, action: &'static str, parse: Parse) -> MethodRouter<App> {
    on(
        method,
        move |State(app): State<App>, req: Request| async move { app.answer(req, action, parse).await },
    )
}

pub(crate) fn routes(hub: &Hub) -> Router {
    let get = |action, f: Parse| route(MethodFilter::GET, action, f);
    let post = |action, f: Parse| route(MethodFilter::POST, action, f);
    let delete = |action, f: Parse| route(MethodFilter::DELETE, action, f);
    Router::new()
        .route(
            SESSION,
            get("get_session", |_| Ok(Command::Session))
                .merge(post("sign_in", |r| Ok(Command::SignIn(r.json()?))))
                .merge(delete("sign_out", |_| Ok(Command::SignOut))),
        )
        .route("/api/me", get("get_actor", |_| Ok(Command::Me)))
        .route(
            "/api/me/password",
            route(MethodFilter::PUT, "change_password", |r| {
                Ok(Command::ChangePassword(r.json()?))
            }),
        )
        .route(
            "/api/me/tokens",
            get("list_tokens", |_| Ok(Command::Tokens))
                .merge(post("issue_token", |r| Ok(Command::Issue(r.json()?)))),
        )
        .route(
            "/api/me/tokens/{id}",
            delete("revoke_token", |r| Ok(Command::Revoke(r.id()))),
        )
        .route(
            "/api/me/ssh-keys",
            get("list_keys", |_| Ok(Command::Keys))
                .merge(post("register_key", |r| Ok(Command::Register(r.json()?)))),
        )
        .route(
            "/api/me/ssh-keys/{id}",
            delete("remove_key", |r| Ok(Command::RemoveKey(r.id()))),
        )
        .route("/api/spaces", get("list_spaces", |_| Ok(Command::Spaces)))
        .route(
            "/api/spaces/{space}",
            get("read_space", |r| Ok(Command::Read(r.id()))),
        )
        .route(
            "/api/spaces/{space}/sites",
            get("list_sites", |r| {
                Ok(Command::ListSites(
                    r.path.split('/').nth(3).unwrap().to_owned(),
                ))
            }),
        )
        .route(
            "/api/spaces/{space}/sites/{site}/validate",
            post("validate_site", |r| {
                let mut segments = r.path.split('/');
                let space = segments.nth(3).unwrap();
                let site = segments.nth(1).unwrap();
                Ok(Command::ValidateSite(
                    space.to_owned(),
                    site.to_owned(),
                    r.json()?,
                ))
            }),
        )
        .route(
            "/api/admin/spaces",
            get("list_teams", |_| Ok(Command::Teams))
                .merge(post("create_team", |r| Ok(Command::Create(r.json()?)))),
        )
        .route(
            "/api/admin/spaces/{space}/access",
            get("read_access", |r| Ok(r.team(Team::Access))),
        )
        .route(
            "/api/admin/spaces/{space}/members",
            post("add_member", |r| Ok(r.team(Team::Add(r.json()?)))),
        )
        .route(
            "/api/admin/spaces/{space}/members/{id}",
            delete("remove_member", |r| Ok(r.team(Team::Remove(r.id())))),
        )
        .route(
            "/api/admin/spaces/{space}/invitations",
            post("invite", |r| Ok(r.team(Team::Invite(r.json()?)))),
        )
        .route(
            "/api/admin/spaces/{space}/invitations/{id}",
            delete("cancel_invitation", |r| Ok(r.team(Team::Cancel(r.id())))),
        )
        .route(
            "/api/admin/spaces/{space}/automations",
            post("create_automation", |r| {
                Ok(r.team(Team::Automate(r.json()?)))
            }),
        )
        .route(
            "/api/admin/spaces/{space}/automations/{actor}",
            delete("revoke_automation", |r| Ok(r.team(Team::Revoke(r.id())))),
        )
        .route(
            ACCEPT_INVITATION,
            post("accept_invitation", |r| Ok(Command::Accept(r.json()?))),
        )
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(map_response(|mut response: Response| async move {
            if response.status() == StatusCode::METHOD_NOT_ALLOWED {
                let mut error =
                    crate::api_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
                if let Some(allow) = response.headers_mut().remove(header::ALLOW) {
                    error.headers_mut().insert(header::ALLOW, allow);
                }
                return error;
            }
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("no-store"),
            );
            response
        }))
        .with_state(App {
            access: hub.access.clone(),
            origin: hub.origin.clone(),
            store_id: hub.status().store_id.clone(),
        })
}

fn one<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

impl App {
    fn credentials(&self, req: &Request) -> Result<Credentials> {
        let headers = req.headers();
        let read = matches!(*req.method(), Method::GET | Method::HEAD);
        // Guest writes have no store-specific session cookie to bind them
        // to the installation the browser expects at this origin.
        let guest =
            req.method() == Method::POST && matches!(req.uri().path(), SESSION | ACCEPT_INVITATION);
        let host = self.origin.split_once("://").unwrap().1;
        if one(headers, "host") != Some(host)
            || ((!read || headers.contains_key(header::ORIGIN))
                && one(headers, "origin") != Some(&self.origin))
            || (!read && one(headers, "x-envalley-request") != Some("1"))
            || (guest && one(headers, "x-envalley-store") != Some(&self.store_id))
        {
            return Err(FORBIDDEN);
        }

        let mut cookie = None;
        for value in headers.get_all(header::COOKIE) {
            for pair in value.to_str().map_err(|_| AMBIGUOUS)?.split(';') {
                if let Some((name, value)) = pair.trim().split_once('=')
                    && name.strip_prefix(COOKIE_PREFIX) == Some(&self.store_id)
                    && cookie.replace(value).is_some()
                {
                    return Err(AMBIGUOUS);
                }
            }
        }
        if headers.contains_key(header::AUTHORIZATION) {
            if cookie.is_some() || headers.get_all(header::AUTHORIZATION).iter().count() != 1 {
                return Err(AMBIGUOUS);
            }
            let auth = one(headers, "authorization").ok_or(UNAUTHENTICATED)?;
            if auth.contains(',') {
                return Err(AMBIGUOUS);
            }
            let (scheme, token) = auth.split_once(' ').ok_or(UNAUTHENTICATED)?;
            if !scheme.eq_ignore_ascii_case("bearer") {
                return Err(UNAUTHENTICATED);
            }
            let token = token.trim_start_matches(' ');
            return Ok(Credentials::Bearer {
                personal: Purpose::Personal.digest(token).ok_or(UNAUTHENTICATED)?,
                automation: Purpose::Automation.digest(token).ok_or(UNAUTHENTICATED)?,
            });
        }
        Ok(Credentials::Browser {
            session: cookie.and_then(|value| Purpose::Session.digest(value)),
            csrf: one(headers, "x-csrf-token").map(str::to_owned),
        })
    }

    async fn parse(&self, req: Request, parse: Parse) -> Result<(Credentials, Command)> {
        let credentials = self.credentials(&req)?;
        let json = matches!(*req.method(), Method::POST | Method::PUT);
        if json
            && !one(req.headers(), "content-type").is_some_and(|v| {
                v.split(';')
                    .next()
                    .unwrap()
                    .trim()
                    .eq_ignore_ascii_case("application/json")
            })
        {
            return Err(Error::new(415, "unsupported_media_type"));
        }
        let uri = req.uri().clone();
        let bytes = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            Bytes::from_request(req, &()),
        )
        .await
        .map_err(|_| BAD_REQUEST)?
        .map_err(|error| match error.status() {
            StatusCode::PAYLOAD_TOO_LARGE => Error::new(413, "payload_too_large"),
            _ => BAD_REQUEST,
        })?;
        if !json && !bytes.is_empty() {
            return Err(BAD_REQUEST);
        }
        let input = Input {
            path: uri.path(),
            bytes: &bytes,
        };
        Ok((credentials, parse(&input)?))
    }

    async fn answer(&self, req: Request, action: &'static str, parse: Parse) -> Response {
        let path = req.uri().path();
        let bearer = matches!(path, "/api/me" | "/api/spaces") || path.starts_with("/api/spaces/");
        let result = match self.parse(req, parse).await {
            Ok((credentials, command)) => self.access.execute(action, credentials, command).await,
            Err(error) => Err(self.access.rejected(action, error).await),
        };
        match result {
            Ok(api::Response::Ok(value)) => Json(value).into_response(),
            Ok(api::Response::Sites(list)) => Json(list).into_response(),
            Ok(api::Response::Done) => StatusCode::NO_CONTENT.into_response(),
            Ok(api::Response::Created(value)) => (StatusCode::CREATED, Json(value)).into_response(),
            Ok(api::Response::Session {
                snapshot,
                date,
                cookie,
            }) => {
                // Use the time of this snapshot. An HTTP server's cached
                // Date can outlive a correction of the system clock.
                let mut reply = (
                    [(header::DATE, httpdate::fmt_http_date(date))],
                    Json(snapshot),
                )
                    .into_response();
                if let Some((value, expiry)) = cookie {
                    reply.headers_mut().insert(
                        header::SET_COOKIE,
                        self.set_cookie(&value, expiry.remaining()).parse().unwrap(),
                    );
                }
                reply
            }
            Ok(api::Response::SignedOut) => (
                StatusCode::NO_CONTENT,
                [(header::SET_COOKIE, self.set_cookie("", 0))],
            )
                .into_response(),
            Err(error) => {
                let status = StatusCode::from_u16(error.status).unwrap();
                let mut reply = (status, Json(json!({"error":error.code}))).into_response();
                if status == StatusCode::UNAUTHORIZED {
                    let scheme = if bearer {
                        "Bearer"
                    } else {
                        r#"Session realm="Envalley""#
                    };
                    reply.headers_mut().insert(
                        header::WWW_AUTHENTICATE,
                        header::HeaderValue::from_static(scheme),
                    );
                }
                if let Some(retry) = error.retry {
                    reply
                        .headers_mut()
                        .insert(header::RETRY_AFTER, retry.into());
                }
                reply
            }
        }
    }

    fn set_cookie(&self, value: &str, ttl: u64) -> String {
        format!(
            "{COOKIE_PREFIX}{}={value}; Path=/; Max-Age={ttl}; Secure; HttpOnly; SameSite=Lax",
            self.store_id
        )
    }
}
