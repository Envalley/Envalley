use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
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
    security::{self, Purpose},
};

#[derive(Clone)]
struct App {
    access: Access,
    origin: String,
    cookie: String,
}

struct Input<'a> {
    path: &'a str,
    bytes: &'a [u8],
}

impl Input<'_> {
    fn json<T: DeserializeOwned>(&self) -> Result<T> {
        // Serde structs also accept positional sequences. This API only
        // admits objects and decodes directly to reject duplicate fields.
        if self.bytes.trim_ascii_start().first() != Some(&b'{') {
            return Err(BAD_REQUEST);
        }
        serde_json::from_slice(self.bytes).map_err(|_| BAD_REQUEST)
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

fn route(method: MethodFilter, parse: Parse) -> MethodRouter<App> {
    on(
        method,
        move |State(app): State<App>, req: Request| async move { app.answer(req, parse).await },
    )
}

pub(crate) fn routes(hub: &Hub) -> Router {
    let get = |f: Parse| route(MethodFilter::GET, f);
    let post = |f: Parse| route(MethodFilter::POST, f);
    let delete = |f: Parse| route(MethodFilter::DELETE, f);
    Router::new()
        .route(
            "/api/session",
            get(|_| Ok(Command::Session))
                .merge(post(|r| Ok(Command::SignIn(r.json()?))))
                .merge(delete(|_| Ok(Command::SignOut))),
        )
        .route("/api/me", get(|_| Ok(Command::Me)))
        .route(
            "/api/me/password",
            route(MethodFilter::PUT, |r| {
                Ok(Command::ChangePassword(r.json()?))
            }),
        )
        .route(
            "/api/me/tokens",
            get(|_| Ok(Command::Tokens)).merge(post(|r| Ok(Command::Issue(r.json()?)))),
        )
        .route(
            "/api/me/tokens/{id}",
            delete(|r| Ok(Command::Revoke(r.id()))),
        )
        .route(
            "/api/me/ssh-keys",
            get(|_| Ok(Command::Keys)).merge(post(|r| Ok(Command::Register(r.json()?)))),
        )
        .route(
            "/api/me/ssh-keys/{id}",
            delete(|r| Ok(Command::RemoveKey(r.id()))),
        )
        .route("/api/spaces", get(|_| Ok(Command::Spaces)))
        .route("/api/spaces/{space}", get(|r| Ok(Command::Read(r.id()))))
        .route(
            "/api/admin/spaces",
            get(|_| Ok(Command::Teams)).merge(post(|r| Ok(Command::Create(r.json()?)))),
        )
        .route(
            "/api/admin/spaces/{space}/access",
            get(|r| Ok(r.team(Team::Access))),
        )
        .route(
            "/api/admin/spaces/{space}/members",
            post(|r| Ok(r.team(Team::Add(r.json()?)))),
        )
        .route(
            "/api/admin/spaces/{space}/members/{id}",
            delete(|r| Ok(r.team(Team::Remove(r.id())))),
        )
        .route(
            "/api/admin/spaces/{space}/invitations",
            post(|r| Ok(r.team(Team::Invite(r.json()?)))),
        )
        .route(
            "/api/admin/spaces/{space}/invitations/{id}",
            delete(|r| Ok(r.team(Team::Cancel(r.id())))),
        )
        .route(
            "/api/admin/spaces/{space}/automations",
            post(|r| Ok(r.team(Team::Automate(r.json()?)))),
        )
        .route(
            "/api/admin/spaces/{space}/automations/{actor}",
            delete(|r| Ok(r.team(Team::Revoke(r.id())))),
        )
        .route(
            "/api/invitations/accept",
            post(|r| Ok(Command::Accept(r.json()?))),
        )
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
            cookie: format!("__Host-envalley-{}", hub.status().store_id),
        })
}

fn one<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

impl App {
    fn credentials(&self, headers: &HeaderMap, read: bool) -> Result<Credentials> {
        let host = self.origin.split_once("://").unwrap().1;
        if one(headers, "host") != Some(host)
            || ((!read || headers.contains_key(header::ORIGIN))
                && one(headers, "origin") != Some(&self.origin))
            || (!read && one(headers, "x-envalley-request") != Some("1"))
        {
            return Err(FORBIDDEN);
        }

        let mut cookie = None;
        for value in headers.get_all(header::COOKIE) {
            for pair in value.to_str().map_err(|_| AMBIGUOUS)?.split(';') {
                if let Some((name, value)) = pair.trim().split_once('=')
                    && name == self.cookie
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
        let (parts, body) = req.into_parts();
        let credentials = self.credentials(
            &parts.headers,
            matches!(parts.method, Method::GET | Method::HEAD),
        )?;
        let json = matches!(parts.method, Method::POST | Method::PUT);
        if json
            && !one(&parts.headers, "content-type").is_some_and(|v| {
                v.split(';')
                    .next()
                    .unwrap()
                    .trim()
                    .eq_ignore_ascii_case("application/json")
            })
        {
            return Err(Error::new(415, "unsupported_media_type"));
        }
        let bytes = to_bytes(body, 16 * 1024)
            .await
            .map_err(|_| Error::new(413, "payload_too_large"))?;
        if !json && !bytes.is_empty() {
            return Err(BAD_REQUEST);
        }
        let input = Input {
            path: parts.uri.path(),
            bytes: &bytes,
        };
        Ok((credentials, parse(&input)?))
    }

    async fn answer(&self, req: Request, parse: Parse) -> Response {
        let path = req.uri().path();
        let bearer = matches!(path, "/api/me" | "/api/spaces") || path.starts_with("/api/spaces/");
        let result = match self.parse(req, parse).await {
            Ok((credentials, command)) => self.access.execute(credentials, command).await,
            Err(error) => Err(self.access.rejected(error).await),
        };
        match result {
            Ok(api::Response::Ok(value)) => Json(value).into_response(),
            Ok(api::Response::Done) => StatusCode::NO_CONTENT.into_response(),
            Ok(api::Response::Created(value)) => (StatusCode::CREATED, Json(value)).into_response(),
            Ok(api::Response::SignedIn {
                snapshot,
                cookie,
                expires,
            }) => {
                let ttl = (expires - security::now() - 1).clamp(0, 43200);
                (
                    [(header::SET_COOKIE, self.set_cookie(&cookie, ttl))],
                    Json(snapshot),
                )
                    .into_response()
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

    fn set_cookie(&self, value: &str, ttl: i64) -> String {
        format!(
            "{}={value}; Path=/; Max-Age={ttl}; Secure; HttpOnly; SameSite=Lax",
            self.cookie
        )
    }
}
