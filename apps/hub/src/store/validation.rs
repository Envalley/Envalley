use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};

use super::{SCHEMA, installation::Record};
use crate::{audit, security};

// Compare SQLite's own representation, including indexes, checks, foreign
// keys and strictness. A version number or a list of column names would miss
// changed constraints. There is only one DDL, shared with initialization.
pub(super) fn schema(db: &Connection) -> Result<()> {
    let model = Connection::open_in_memory()?;
    model.pragma_update(None, "foreign_keys", true)?;
    model.execute_batch(SCHEMA)?;
    ensure!(
        catalog(db)? == catalog(&model)?,
        "Unexpected database schema"
    );
    Ok(())
}

type Definition = (String, String, String, Option<String>);

fn catalog(db: &Connection) -> rusqlite::Result<Vec<Definition>> {
    db.prepare("SELECT type, name, tbl_name, sql FROM main.sqlite_schema ORDER BY type, name")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect()
}

pub(super) fn metadata(db: &Connection, record: &Record) -> Result<()> {
    ensure!(record.mode == "normal", "Installation mode is not normal");
    let (key, store, history, admin): (i64, String, String, String) = db
        .query_one(
            "SELECT id, store_id, history_id, admin_actor_id FROM hub_metadata",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .context("Expected one hub_metadata row")?;
    ensure!(
        key == 1 && security::valid_id(&store) && security::valid_id(&history),
        "Invalid hub_metadata key or identifier"
    );
    ensure!(
        store == record.store_id && history == record.history_id,
        "Database and installation identifiers differ"
    );
    let (login, phc): (String, String) = db
        .query_one(
            "SELECT login, phc FROM accounts
             JOIN actors ON actors.id = accounts.actor_id AND actors.kind = 'human'
             JOIN access_events AS e ON e.subject_id = accounts.actor_id AND e.sequence = 1
             WHERE accounts.actor_id = ?1 AND revision > 0 AND e.history_id = ?2
               AND e.action = 'initialize' AND e.initiator = 'local_operator' AND e.result = 'allowed'",
            params![admin, history],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .context("Cannot verify the initial administrator")?;
    ensure!(
        security::valid_id(&admin)
            && security::login(&login).as_ref() == Some(&login)
            && security::valid_hash(&phc),
        "Invalid administrator account"
    );
    Ok(())
}

pub(super) fn consistent(db: &Connection, record: &Record, wal_header: bool) -> Result<()> {
    ensure!(wal_header, "Expected WAL mode in hub.sqlite3");
    metadata(db, record)?;
    ensure!(
        !db.prepare("PRAGMA main.foreign_key_check")?.exists([])?,
        "Broken database reference"
    );
    let check: String = db.query_one("PRAGMA main.integrity_check(1)", [], |r| r.get(0))?;
    ensure!(check == "ok", "Database integrity check failed");

    // Relationships and exact byte-length ID invariants that cannot be bypassed
    // even by SQLite's NUL-terminated length()/GLOB or ignore_check_constraints.
    let mut invalid = db.prepare(
        "SELECT 1 FROM actors x
           LEFT JOIN accounts a ON a.actor_id = x.id
           LEFT JOIN automations b ON b.actor_id = x.id
           LEFT JOIN spaces s ON s.owner_id = x.id
           LEFT JOIN memberships m ON m.space_id = s.id AND m.actor_id = x.id AND m.revoked_at IS NULL
          WHERE octet_length(x.id) != 32
             OR (x.kind = 'human' AND (a.actor_id IS NULL OR b.id IS NOT NULL OR m.id IS NULL))
             OR (x.kind = 'automation' AND (a.actor_id IS NOT NULL OR b.id IS NULL))
         UNION ALL
         SELECT 1 FROM spaces WHERE octet_length(id) != 32
         UNION ALL
         SELECT 1 FROM sites WHERE octet_length(id) != 32
         UNION ALL
         SELECT 1 FROM memberships m JOIN spaces s ON s.id = m.space_id
          WHERE octet_length(m.id) != 32
             OR (s.kind = 'personal' AND (s.owner_id != m.actor_id OR m.revoked_at IS NOT NULL))
         UNION ALL
         SELECT 1 FROM tokens t JOIN memberships m ON m.id = t.membership_id
          WHERE octet_length(t.id) != 32 OR (t.revoked_at IS NULL AND m.revoked_at IS NOT NULL)
         UNION ALL
         SELECT 1 FROM ssh_keys WHERE octet_length(id) != 32
         UNION ALL
         SELECT 1 FROM automations b JOIN spaces s ON s.id = b.space_id
          WHERE octet_length(b.id) != 32 OR s.kind != 'shared'
         UNION ALL
         SELECT 1 FROM invitations i JOIN spaces s ON s.id = i.space_id
          WHERE octet_length(i.id) != 32
             OR s.kind != 'shared'
             OR i.issuer_id != (SELECT admin_actor_id FROM hub_metadata)
             OR (i.outcome IS NULL AND EXISTS (SELECT 1 FROM accounts a WHERE a.login = i.login))",
    )?;
    ensure!(!invalid.exists([])?, "Inconsistent access records");
    // Each binding must have exactly one matching operator decision, even
    // when it is older than the inspection report. Check both directions.
    let mut registrations = db.prepare(
        "WITH changes AS (
            SELECT id, space_id, 1 AS delta FROM sites
            UNION ALL
            SELECT target_id, space_id, -1 FROM access_events
             WHERE action='register_site' AND result='allowed'
         )
         SELECT 1 FROM changes GROUP BY id, space_id HAVING sum(delta) != 0
         UNION ALL
         SELECT 1 FROM access_events WHERE action='register_site'
           AND (initiator != 'local_operator' OR (result='allowed' AND reason != 'ok')
                OR (result='denied' AND (space_id IS NOT NULL OR target_id IS NOT NULL
                    OR reason NOT IN ('invalid_request', 'conflict', 'unavailable')))
                OR credential_kind IS NOT NULL OR credential_id IS NOT NULL OR subject_id IS NOT NULL
                OR grant_id IS NOT NULL OR attempt_id IS NOT NULL OR suppressed != 0)",
    )?;
    ensure!(
        !registrations.exists([])?,
        "Inconsistent site registrations"
    );
    let mut names = db.prepare(
        "SELECT name FROM spaces
         UNION ALL SELECT name FROM sites
         UNION ALL SELECT name FROM tokens
         UNION ALL SELECT name FROM automations",
    )?;
    let mut rows = names.query([])?;
    while let Some(row) = rows.next()? {
        let value = row.get_ref(0)?.as_str()?;
        ensure!(
            crate::access::valid_resource_name(value),
            "Invalid stored resource name"
        );
    }
    let mut keys = db.prepare("SELECT public_key, fingerprint FROM ssh_keys")?;
    let mut rows = keys.query([])?;
    while let Some(row) = rows.next()? {
        let raw = row.get_ref(0)?.as_str()?;
        let fingerprint = row.get_ref(1)?.as_str()?;
        ensure!(
            crate::access::valid_ssh_key(raw, fingerprint),
            "Invalid stored SSH key"
        );
    }
    let mut timestamps = db.prepare(
        "SELECT granted_at FROM memberships
         UNION ALL SELECT revoked_at FROM memberships WHERE revoked_at IS NOT NULL
         UNION ALL SELECT created_at FROM invitations
         UNION ALL SELECT expires_at FROM invitations
         UNION ALL SELECT created_at FROM tokens
         UNION ALL SELECT revoked_at FROM tokens WHERE revoked_at IS NOT NULL
         UNION ALL SELECT created_at FROM automations
         UNION ALL SELECT revoked_at FROM automations WHERE revoked_at IS NOT NULL
         UNION ALL SELECT created_at FROM ssh_keys
         UNION ALL SELECT revoked_at FROM ssh_keys WHERE revoked_at IS NOT NULL",
    )?;
    let mut rows = timestamps.query([])?;
    while let Some(row) = rows.next()? {
        ensure!(
            security::valid_timestamp(row.get(0)?),
            "Invalid stored timestamp"
        );
    }
    ensure!(
        audit::valid_events(db, &record.history_id)?,
        "incomplete access records"
    );
    Ok(())
}
