//! Only internal identifiers and fixed vocabulary cross the event boundary.
use std::{collections::HashMap, fmt::Write, time::Duration};

use crate::security::{id, timestamp, valid_id, valid_timestamp};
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

    // A verified target takes precedence over the credential's own scope.
    // Only a grant checked against that target can be attributed to it.
    pub fn locate(&mut self, space: &str, target: &str) {
        self.space = Some(space.to_owned());
        self.target = Some(target.to_owned());
        self.grant = None;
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

const WINDOW: Duration = Duration::from_secs(10);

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
        if event.initiator != "anonymous" || event.credential.is_some() {
            return event.write(db, history, now);
        }
        let key = (event.action, reason);
        let mut flushed = Ok(());
        if self.0.get(&key).is_some_and(|(until, _)| elapsed >= *until) {
            flushed = self.flush(db, history, now, elapsed);
        }
        if let Some((_, count)) = self.0.get_mut(&key) {
            *count = count.saturating_add(1);
            return flushed;
        }
        let first = event.write(db, history, now);
        self.0
            .insert(key, (elapsed + WINDOW, i64::from(first.is_err())));
        first.and(flushed)
    }

    pub fn flush(
        &mut self,
        db: &Connection,
        history: &str,
        now: i64,
        elapsed: Duration,
    ) -> Result<()> {
        let mut result = Ok(());
        self.0.retain(|&(action, reason), (until, count)| {
            if elapsed < *until {
                return true;
            }
            if *count > 0 {
                let mut summary = Event::new(action);
                summary.result = "denied";
                summary.reason = reason;
                if let Err(error) = summary.insert(db, history, now, *count) {
                    // Bound retries even when the owner wakes up for every request.
                    *until = elapsed.saturating_add(WINDOW);
                    result = Err(error);
                    return true;
                }
            }
            false
        });
        result
    }
}

fn known_field(label: &str, value: &str, expected_history: &str) -> (bool, bool) {
    match label {
        "history_id" => {
            let safe = valid_id(value);
            (safe, safe && value == expected_history)
        }
        "initiator" => {
            let ok = valid_id(value) || matches!(value, "anonymous" | "local_operator");
            (ok, ok)
        }
        "credential_kind" => {
            let ok = CREDENTIALS.contains(&value);
            (ok, ok)
        }
        "action" => {
            let ok = ACTIONS.contains(&value);
            (ok, ok)
        }
        "result" => {
            let ok = matches!(value, "allowed" | "denied");
            (ok, ok)
        }
        "reason" => {
            let ok = REASONS.contains(&value);
            (ok, ok)
        }
        _ => {
            let ok = valid_id(value);
            (ok, ok)
        }
    }
}

pub fn valid_events(db: &Connection, expected_history: &str) -> anyhow::Result<bool> {
    const LABELS: [&str; 13] = [
        "id",
        "history_id",
        "initiator",
        "credential_kind",
        "credential_id",
        "action",
        "space_id",
        "target_id",
        "subject_id",
        "attempt_id",
        "grant_id",
        "result",
        "reason",
    ];
    let mut query = db.prepare(
        "SELECT created_at, id, history_id, initiator, credential_kind, credential_id,
                action, space_id, target_id, subject_id, attempt_id, grant_id, result, reason, suppressed
         FROM access_events",
    )?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        if !valid_timestamp(row.get(0)?) || row.get::<_, i64>(14)? < 0 {
            return Ok(false);
        }
        for (offset, label) in LABELS.iter().enumerate() {
            if let Some(value) = row.get_ref(offset + 1)?.as_str_or_null()?
                && !known_field(label, value, expected_history).1
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

pub fn inspect(db: &Connection, expected_history: &str, output: &mut String) -> anyhow::Result<()> {
    let mut query = db.prepare(
        "SELECT created_at, id, history_id, initiator, credential_kind, credential_id,
                action, space_id, target_id, subject_id, attempt_id, grant_id, result, reason, suppressed
         FROM (SELECT * FROM access_events ORDER BY sequence DESC LIMIT 100)
         ORDER BY sequence",
    )?;
    let mut complete = true;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let at = match row.get_ref(0)? {
            rusqlite::types::ValueRef::Integer(value) => timestamp(value).unwrap_or_else(|_| {
                complete = false;
                "unknown".into()
            }),
            _ => {
                complete = false;
                "unknown".into()
            }
        };
        let mut line = format!("Event {at}");
        for (index, label) in row.as_ref().column_names().enumerate().skip(1) {
            if label == "suppressed" {
                continue;
            }
            let value = match row.get_ref(index)? {
                rusqlite::types::ValueRef::Null => continue,
                rusqlite::types::ValueRef::Text(bytes) => match std::str::from_utf8(bytes) {
                    Ok(text) => text,
                    Err(_) => {
                        complete = false;
                        write!(line, " {label}=unknown")?;
                        continue;
                    }
                },
                _ => {
                    complete = false;
                    write!(line, " {label}=unknown")?;
                    continue;
                }
            };
            let (safe, known) = known_field(label, value, expected_history);
            complete &= known;
            write!(line, " {label}={}", if safe { value } else { "unknown" })?;
        }
        match row.get_ref(14)? {
            rusqlite::types::ValueRef::Integer(value) => write!(line, " suppressed={value}")?,
            _ => {
                complete = false;
                write!(line, " suppressed=unknown")?;
            }
        }
        output.push_str(&line);
        output.push('\n');
    }
    anyhow::ensure!(complete, "Cannot display every event field");
    Ok(())
}

// Inspection can run against an inconsistent store. Never interpolate
// arbitrary database text (including terminal escapes) in diagnostics.
const CREDENTIALS: &[&str] = &["session", "token", "automation", "ssh_key", "invitation"];
const ACTIONS: &[&str] = &[
    "initialize",
    "register_site",
    "list_sites",
    "validate_site",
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
    "probe_files",
    "list_files",
    "read_file",
    "pending",
    "open",
    "stop",
    "close",
    "confirmed",
];
const REASONS: &[&str] = &[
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
    "session_active",
    "key_unavailable",
    "stale_access",
    "release_changed",
    "account_exists",
    "already_member",
    "login_reserved",
    "rate_limited",
    "payload_too_large",
    "unsupported_media_type",
    "stale_target",
    "path_not_found",
    "path_forbidden",
    "unsupported_path",
    "source_changed",
    "directory_too_large",
    "files_unavailable",
    "guest_not_running",
    "source_failed",
    "source_timeout",
    "guest_identity",
    "completed",
    "disconnected",
];

#[cfg(test)]
pub(crate) fn is_known_reason(value: &str) -> bool {
    REASONS.contains(&value)
}

#[test]
fn unavailable_denial_summaries_keep_count_and_back_off_until_the_next_window() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(include_str!("schema.sql")).unwrap();
    let mut denials = Denials::default();
    let history = id();
    let deny = |denials: &mut Denials, at| {
        denials.record(
            &db,
            &history,
            0,
            Duration::from_secs(at),
            Event::new("sign_in"),
            "forbidden",
        )
    };
    deny(&mut denials, 0).unwrap();
    deny(&mut denials, 1).unwrap();
    db.pragma_update(None, "query_only", true).unwrap();
    assert!(deny(&mut denials, 10).is_err());
    // Neither the periodic sweep nor another request retries on a busy disk.
    for at in 11..20 {
        denials
            .flush(&db, &history, 0, Duration::from_secs(at))
            .unwrap();
        deny(&mut denials, at).unwrap();
    }
    db.pragma_update(None, "query_only", false).unwrap();
    deny(&mut denials, 20).unwrap();
    let totals:(i64,i64)=db.query_one(
        "SELECT count(*),sum(suppressed) FROM access_events WHERE action='sign_in' AND reason='forbidden'",
        [],|row|Ok((row.get(0)?,row.get(1)?))
    ).unwrap();
    assert_eq!(totals, (3, 11));
}
