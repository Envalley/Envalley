use rusqlite::{OptionalExtension, params};
use serde_json::json;
use ssh_key::{Algorithm, HashAlg, PublicKey};

use super::{
    Owner, Revoke,
    contract::*,
    identity::{Identity, Method},
    spaces::{changed, name, rows, text},
};
use crate::{
    audit::Event,
    security::{Purpose, id, timestamp, valid_id},
};

pub(super) fn public_key(raw: &str) -> Result<(String, String)> {
    if raw.contains(['\r', '\n', '\0']) {
        return Err(BAD_REQUEST);
    }
    let key = canonical_key(PublicKey::from_openssh(raw).map_err(|_| BAD_REQUEST)?)?;
    let canonical = key.to_openssh().map_err(|_| BAD_REQUEST)?;
    Ok((canonical, key.fingerprint(HashAlg::Sha256).to_string()))
}

pub(super) fn canonical_key(mut key: PublicKey) -> Result<PublicKey> {
    if key.algorithm() != Algorithm::Ed25519 {
        return Err(BAD_REQUEST);
    }
    key.set_comment("");
    Ok(key)
}

pub(super) fn manage(
    owner: &Owner,
    user: &Identity,
    command: Command,
    event: &mut Event,
    now: i64,
) -> Result<Response> {
    let db = &owner.db;
    let actor = &user.actor;
    event.subject = Some(actor.clone());
    match command {
        Command::Tokens => {
            let items = rows(
                db,
                "SELECT t.id, t.name, t.space_id, t.created_at FROM tokens t
                 JOIN memberships m ON t.membership_id=m.id AND t.actor_id=m.actor_id
                    AND t.space_id=m.space_id
                 WHERE t.actor_id=? AND t.revoked_at IS NULL AND m.revoked_at IS NULL
                 ORDER BY t.id",
                [actor],
                |row| {
                    Ok(json!({
                        "id": text(row, 0)?, "name": text(row, 1)?,
                        "spaceId": text(row, 2)?, "createdAt": timestamp(row.get(3)?)?,
                    }))
                },
            )?;
            Ok(Response::Ok(json!({"items":items})))
        }
        Command::Issue(input) => {
            let name = name(&input.name)?;
            if !valid_id(&input.space_id) || !valid_id(&input.membership_id) {
                return Err(BAD_REQUEST);
            }
            let membership = user.grant(db, &input.space_id)?;
            event.space = Some(input.space_id.clone());
            if membership != input.membership_id {
                return Err(NOT_FOUND);
            }
            event.grant = Some(membership.clone());
            let token = id();
            let (secret, digest) = Purpose::Personal.issue();
            if db.execute(
                "INSERT INTO tokens(id,actor_id,space_id,membership_id,name,digest,created_at)
                 VALUES (?,?,?,?,?,?,?)
                 ON CONFLICT(actor_id,space_id,name) WHERE revoked_at IS NULL DO NOTHING",
                params![token, actor, input.space_id, membership, name, digest, now],
            )? == 0
            {
                return Err(CONFLICT);
            }
            event.target = Some(token.clone());
            Ok(Response::Created(json!({
                "id": token, "name": name, "spaceId": input.space_id,
                "createdAt": timestamp(now)?, "token": secret,
            })))
        }
        Command::Revoke(token) => {
            let space = db
                .query_row(
                    "SELECT space_id FROM tokens WHERE actor_id=? AND id=? AND revoked_at IS NULL",
                    params![actor, token],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(NOT_FOUND)?;
            event.space = Some(space);
            event.target = Some(token.clone());
            owner
                .channels
                .revoke(Revoke::Credential(Method::Personal, &token));
            changed(db.execute(
                "UPDATE tokens SET revoked_at=? WHERE actor_id=? AND id=? AND revoked_at IS NULL",
                params![now, actor, token],
            )?)?;
            Ok(Response::Done)
        }
        Command::Keys => {
            let items = rows(
                db,
                "SELECT id, fingerprint, created_at FROM ssh_keys
                 WHERE actor_id=? AND revoked_at IS NULL ORDER BY id",
                [actor],
                |row| {
                    Ok(json!({
                        "id": text(row, 0)?, "fingerprint": text(row, 1)?,
                        "createdAt": timestamp(row.get(2)?)?,
                    }))
                },
            )?;
            Ok(Response::Ok(json!({"items":items})))
        }
        Command::Register(input) => {
            let (key, fingerprint) = public_key(&input.public_key)?;
            let registration = id();
            if db.execute(
                "INSERT INTO ssh_keys(id,actor_id,public_key,fingerprint,created_at)
                 VALUES (?,?,?,?,?)
                 ON CONFLICT(public_key) WHERE revoked_at IS NULL DO NOTHING",
                params![registration, actor, key, fingerprint, now],
            )? == 0
            {
                return Err(Error::new(409, "key_unavailable"));
            }
            event.target = Some(registration.clone());
            Ok(Response::Created(
                json!({"id":registration,"fingerprint":fingerprint,"createdAt":timestamp(now)?}),
            ))
        }
        Command::RemoveKey(key) => {
            if !db
                .prepare_cached(
                    "SELECT 1 FROM ssh_keys WHERE actor_id=? AND id=? AND revoked_at IS NULL",
                )?
                .exists(params![actor, key])?
            {
                return Err(NOT_FOUND);
            }
            event.target = Some(key.clone());
            owner.channels.revoke(Revoke::Credential(Method::Ssh, &key));
            changed(db.execute(
                "UPDATE ssh_keys SET revoked_at=? WHERE actor_id=? AND id=? AND revoked_at IS NULL",
                params![now, actor, key],
            )?)?;
            Ok(Response::Done)
        }
        _ => Err(FORBIDDEN),
    }
}
