use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, de::DeserializeOwned};

use super::{Installation, Store, close, close_read_only, commit, read_current, validation};
use crate::{
    access,
    audit::Event,
    security,
    sites::{Profile, valid_profile},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Registration {
    space_id: String,
    name: String,
    profile: String,
    placement: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Lookup {
    space_id: String,
    profile: String,
}

fn object<T: DeserializeOwned>(input: &[u8]) -> Option<T> {
    if input.len() > 16 * 1024 {
        return None;
    }
    let text = std::str::from_utf8(input).ok()?;
    if text.trim_ascii_start().as_bytes().first() != Some(&b'{') {
        return None;
    }
    serde_json::from_str(text).ok()
}

fn pair(site: &str, space: &str) -> String {
    format!("Site id={site} space_id={space}")
}

impl Store {
    pub async fn register_site(dir: &Path, input: &[u8]) -> Result<String> {
        let mut store = Self::open(dir)?;
        let mut event = Event::new("register_site");
        event.initiator = "local_operator".into();
        let reject = |db: &rusqlite::Connection, mut event: Event, reason| -> Result<String> {
            event.result = "denied";
            event.reason = reason;
            event
                .write(db, &store.history_id, security::now())
                .context("Cannot record registration denial")?;
            bail!(
                "{}",
                match reason {
                    "invalid_request" => "Invalid registration request",
                    "unavailable" =>
                        "Cannot verify the Engine. Check the private profile and connection",
                    _ => "Registration not permitted",
                }
            )
        };
        let Some(request) = object::<Registration>(input).filter(|r| {
            valid_profile(&r.profile)
                && security::valid_id(&r.space_id)
                && r.placement == "external"
                && !r.name.chars().any(char::is_control)
                && access::valid_resource_name(r.name.trim())
        }) else {
            return reject(&store.db, event, "invalid_request");
        };
        if !store
            .db
            .prepare(
                "SELECT 1 FROM spaces WHERE id=?1 AND NOT EXISTS
                (SELECT 1 FROM sites WHERE profile=?2)",
            )?
            .exists(params![request.space_id, request.profile])?
        {
            return reject(&store.db, event, "conflict");
        }
        let Some(profile) = Profile::load(&store.owner, &request.profile) else {
            return reject(&store.db, event, "unavailable");
        };
        if !profile.verified().await {
            return reject(&store.db, event, "unavailable");
        }

        // Hold the directory lock across the probe, but start the write
        // transaction only after the Engine authenticated its identity.
        let site = security::id();
        let tx = store.db.transaction()?;
        let inserted = tx.execute(
            "INSERT INTO sites(id, space_id, name, profile, engine_fingerprint)
             SELECT ?, id, ?, ?, ? FROM spaces WHERE id=? ON CONFLICT DO NOTHING",
            params![
                site,
                request.name.trim(),
                request.profile,
                profile.expected,
                request.space_id
            ],
        )?;
        if inserted == 0 {
            tx.rollback()?;
            return reject(&store.db, event, "conflict");
        }
        event.locate(&request.space_id, &site);
        event.write(&tx, &store.history_id, security::now())?;
        commit(tx)
            .and_then(|_| close(store.db, store.owner))
            .context("Check inspect DIR --site before retrying")?;
        Ok(pair(&site, &request.space_id))
    }

    pub fn inspect_site(dir: &Path, input: &[u8]) -> Result<(bool, String)> {
        let request: Lookup = object(input).context("Invalid site lookup")?;
        ensure!(
            valid_profile(&request.profile) && security::valid_id(&request.space_id),
            "Invalid site lookup"
        );
        let local = Installation::open(dir)?;
        let unknown = || (false, "inspection only".to_owned());
        let Ok((db, wal, remove_shm)) = read_current(&local) else {
            return Ok(unknown());
        };
        let result = validation::consistent(&db, &local.record, wal).and_then(|_| {
            let id: Option<String> = db
                .query_row(
                    "SELECT id FROM sites WHERE space_id=? AND profile=?",
                    params![request.space_id, request.profile],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(id.map_or_else(
                || "not_registered".into(),
                |id| pair(&id, &request.space_id),
            ))
        });
        close_read_only(db, &local, remove_shm)?;
        Ok(result.map_or_else(|_| unknown(), |text| (true, text)))
    }
}
