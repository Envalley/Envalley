//! Only internal identifiers and fixed vocabulary cross the event boundary.
use std::{collections::HashMap, fmt::Write, time::Duration};

use crate::security::{id, timestamp, valid_id};
use rusqlite::{Connection, Result, params};

#[derive(Clone)]
pub struct Event {
    pub action: &'static str,
    pub initiator: String,
    pub method: Option<&'static str>,
    pub credential: Option<String>,
    pub space: Option<String>,
    pub target: Option<String>,
    pub subject: Option<String>,
    pub attempt: Option<String>,
    pub grant: Option<String>,
    pub result: &'static str,
    pub reason: &'static str,
}

impl Event {
    pub fn new(action: &'static str) -> Self {
        Self {
            action,
            initiator: "anonymous".into(),
            method: None,
            credential: None,
            space: None,
            target: None,
            subject: None,
            attempt: None,
            grant: None,
            result: "allowed",
            reason: "ok",
        }
    }

    pub fn write(&self, db: &Connection, history: &str, now: i64) -> Result<()> {
        self.insert(db, history, now, 0)
    }

    fn insert(&self, db: &Connection, history: &str, now: i64, suppressed: i64) -> Result<()> {
        db.prepare_cached(
            "INSERT INTO access_events
                (id, created_at, history_id, initiator, credential_kind, credential_id,
                 action, space_id, target_id, subject_id, attempt_id, grant_id, result, reason, suppressed)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )?
        .execute(params![
            id(),
            now,
            history,
            self.initiator,
            self.method,
            self.credential,
            self.action,
            self.space,
            self.target,
            self.subject,
            self.attempt,
            self.grant,
            self.result,
            self.reason,
            suppressed
        ])?;
        Ok(())
    }
}

pub fn local(
    db: &Connection,
    history: &str,
    action: &'static str,
    actor: &str,
    now: i64,
) -> Result<()> {
    let mut event = Event::new(action);
    event.initiator = "local_operator".into();
    event.subject = Some(actor.to_owned());
    event.write(db, history, now)
}

// Keys come solely from program constants. The first anonymous denial per
// action and reason in each interval is written immediately.
#[derive(Default)]
pub struct Denials(HashMap<(&'static str, &'static str), (Duration, i64)>);

impl Denials {
    pub fn record(
        &mut self,
        db: &Connection,
        history: &str,
        now: i64,
        elapsed: Duration,
        mut event: Event,
        reason: &'static str,
    ) -> Result<()> {
        event.result = "denied";
        event.reason = reason;
        if event.initiator == "anonymous" {
            let key = (event.action, reason);
            if let Some((until, count)) = self.0.get_mut(&key)
                && elapsed < *until
            {
                *count += 1;
                return Ok(());
            }
            self.flush(db, history, now, elapsed)?;
            self.0.insert(key, (elapsed + Duration::from_secs(10), 0));
        }
        event.write(db, history, now)
    }

    pub fn flush(
        &mut self,
        db: &Connection,
        history: &str,
        now: i64,
        elapsed: Duration,
    ) -> Result<()> {
        let mut result = Ok(());
        self.0.retain(|&(action, reason), &mut (until, count)| {
            if elapsed < until {
                return true;
            }
            if count > 0 {
                let mut summary = Event::new(action);
                summary.result = "denied";
                summary.reason = reason;
                if let Err(error) = summary.insert(db, history, now, count) {
                    result = Err(error);
                    return true;
                }
            }
            false
        });
        result
    }
}

pub fn inspect(db: &Connection) -> anyhow::Result<String> {
    let mut query = db.prepare(
        "SELECT created_at, id, history_id, initiator, credential_kind, credential_id,
                action, space_id, target_id, subject_id, attempt_id, grant_id, result, reason, suppressed
         FROM (SELECT * FROM access_events ORDER BY sequence DESC LIMIT 100)
         ORDER BY sequence",
    )?;
    let mut output = String::new();
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let at = timestamp(row.get(0)?)?;
        write!(output, "Event {at}")?;
        for (index, label) in row.as_ref().column_names().enumerate().skip(1) {
            if label == "suppressed" {
                continue;
            }
            let Some(value) = row.get::<_, Option<String>>(index)? else {
                continue;
            };
            let known = match label {
                "initiator" => {
                    valid_id(&value) || matches!(value.as_str(), "anonymous" | "local_operator")
                }
                "credential_kind" | "action" | "result" | "reason" => {
                    VOCABULARY.contains(&value.as_str())
                }
                _ => valid_id(&value),
            };
            write!(
                output,
                " {label}={}",
                if known { &value } else { "unknown" }
            )?;
        }
        writeln!(output, " suppressed={}", row.get::<_, i64>("suppressed")?)?;
    }
    Ok(output)
}

// Inspection can run against an inconsistent store. Never interpolate
// arbitrary database text (including terminal escapes) in diagnostics.
const VOCABULARY: &[&str] = &[
    "request",
    "session",
    "token",
    "automation",
    "ssh_key",
    "invitation",
    "initialize",
    "reset_password",
    "sign_in",
    "sign_out",
    "expire",
    "change_password",
    "get_session",
    "get_actor",
    "list_spaces",
    "read_space",
    "list_teams",
    "create_team",
    "read_access",
    "add_member",
    "remove_member",
    "invite",
    "cancel_invitation",
    "accept_invitation",
    "list_tokens",
    "issue_token",
    "revoke_token",
    "list_keys",
    "register_key",
    "remove_key",
    "create_automation",
    "revoke_automation",
    "ssh_proof",
    "pending",
    "open",
    "stop",
    "close",
    "confirmed",
    "allowed",
    "denied",
    "ok",
    "revoked",
    "expired",
    "cancelled",
    "target_changed",
    "shutdown",
    "unavailable",
    "invalid_request",
    "forbidden",
    "not_found",
    "invalid_credentials",
    "unauthenticated",
    "stale_session",
    "ambiguous_credentials",
    "invalid_invitation",
    "invalid_password",
    "conflict",
    "key_unavailable",
    "stale_access",
    "account_exists",
    "already_member",
    "login_reserved",
    "rate_limited",
    "payload_too_large",
    "unsupported_media_type",
];
