use rusqlite::{Connection, OptionalExtension, Params, Row, params};
use serde_json::{Value, json};

use super::{
    Owner, Revoke,
    contract::*,
    identity::{Identity, Method},
};
use crate::{
    audit::Event,
    security::{self, Purpose, id, timestamp},
};

pub(crate) fn create_human(
    db: &Connection,
    login: &str,
    phc: &str,
    now: i64,
) -> rusqlite::Result<String> {
    let actor = id();
    let space = id();
    db.execute("INSERT INTO actors VALUES (?,'human')", [&actor])?;
    db.execute(
        "INSERT INTO accounts(actor_id,login,phc) VALUES (?,?,?)",
        params![actor, login, phc],
    )?;
    db.execute(
        "INSERT INTO spaces(id,kind,name,owner_id) VALUES (?,'personal','Personal',?)",
        params![space, actor],
    )?;
    join(db, &space, &actor, now)?;
    Ok(actor)
}

pub(super) fn join(db: &Connection, team: &str, actor: &str, now: i64) -> rusqlite::Result<String> {
    let membership = id();
    db.execute(
        "INSERT INTO memberships(id,space_id,actor_id,granted_at) VALUES (?,?,?,?)",
        params![membership, team, actor, now],
    )?;
    Ok(membership)
}

pub(super) fn changed(count: usize) -> Result<()> {
    if count == 1 { Ok(()) } else { Err(NOT_FOUND) }
}

pub(super) fn name(raw: &str) -> Result<&str> {
    let value = raw.trim();
    if !(1..=80).contains(&value.chars().count()) || value.chars().any(char::is_control) {
        return Err(BAD_REQUEST);
    }
    Ok(value)
}

pub(super) fn rows(
    db: &Connection,
    sql: &str,
    params: impl Params,
    item: impl Fn(&Row<'_>) -> Result<Value>,
) -> Result<Vec<Value>> {
    let mut statement = db.prepare_cached(sql)?;
    let mut rows = statement.query(params)?;
    let mut list = Vec::new();
    while let Some(row) = rows.next()? {
        list.push(item(row)?);
    }
    Ok(list)
}

pub(super) fn items_response(items: Vec<Value>) -> Response {
    let mut object = serde_json::Map::with_capacity(1);
    object.insert("items".to_owned(), Value::Array(items));
    Response::Ok(Value::Object(object))
}

pub(super) fn text(row: &Row<'_>, index: usize) -> rusqlite::Result<String> {
    row.get(index)
}

fn space(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({"id":text(row,0)?,"kind":text(row,1)?,"name":text(row,2)?}))
}

pub(super) fn read(
    db: &Connection,
    user: &Identity,
    space_id: &str,
    event: &mut Event,
) -> Result<Response> {
    let mut value = db
        .prepare_cached("SELECT id,kind,name FROM spaces WHERE id=?")?
        .query_row([space_id], space)
        .optional()?
        .ok_or(NOT_FOUND)?;
    event.locate(space_id, space_id);
    let grant = user.grant(db, space_id)?;
    event.grant = Some(grant.clone());
    if user.method == Method::Session {
        value["membershipId"] = grant.into();
    }
    Ok(Response::Ok(value))
}

pub(super) fn list(db: &Connection, user: &Identity) -> Result<Response> {
    let items = if let Some(scope) = &user.scope {
        vec![db.query_one(
            "SELECT id,kind,name FROM spaces WHERE id=?",
            [&scope.space],
            space,
        )?]
    } else {
        rows(
            db,
            "SELECT s.id,s.kind,s.name,m.id FROM spaces s
             JOIN memberships m ON m.space_id=s.id AND m.revoked_at IS NULL
             WHERE m.actor_id=? AND (s.kind='shared' OR s.owner_id=m.actor_id)
             ORDER BY s.kind, s.name, s.id",
            [&user.actor],
            |row| {
                let mut value = space(row)?;
                value["membershipId"] = text(row, 3)?.into();
                Ok(value)
            },
        )?
    };
    Ok(items_response(items))
}

pub(super) fn manage(
    owner: &Owner,
    user: &Identity,
    command: Command,
    event: &mut Event,
    now: i64,
) -> Result<Response> {
    let db = &owner.db;
    let admin: bool = db.query_one(
        "SELECT admin_actor_id=? FROM hub_metadata",
        [&user.actor],
        |row| row.get(0),
    )?;
    if !admin {
        return Err(FORBIDDEN);
    }
    match command {
        Command::Teams => {
            let items = rows(
                db,
                "SELECT id,kind,name FROM spaces WHERE kind='shared' ORDER BY name,id",
                [],
                |row| Ok(space(row)?),
            )?;
            Ok(items_response(items))
        }
        Command::Create(input) => {
            let name = name(&input.name)?;
            let team = id();
            if db.execute(
                "INSERT INTO spaces(id,kind,name) VALUES (?,'shared',?)
                    ON CONFLICT(name) WHERE kind='shared' DO NOTHING",
                params![team, name],
            )? == 0
            {
                return Err(CONFLICT);
            }
            event.space = Some(team.clone());
            event.target = Some(join(db, &team, &user.actor, now)?);
            event.subject = Some(user.actor.clone());
            Ok(Response::Created(
                json!({"id":team,"name":name,"kind":"shared"}),
            ))
        }
        Command::Team(team, operation) => {
            let revision: i64 = db
                .query_row(
                    "SELECT revision FROM spaces WHERE id=? AND kind='shared'",
                    [&team],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or(NOT_FOUND)?;
            event.space = Some(team.clone());
            if matches!(operation, Team::Access) {
                return access(db, &team, revision, now);
            }
            let expected = match &operation {
                Team::Add(a) | Team::Invite(a) => Some(a.revision),
                Team::Automate(a) => Some(a.revision),
                _ => None,
            };
            if expected.is_some_and(|r| !(1..=9_007_199_254_740_991).contains(&r)) {
                return Err(BAD_REQUEST);
            }
            if expected.is_some_and(|r| r != revision) {
                return Err(Error::new(409, "stale_access"));
            }
            let result = change(owner, &team, operation, event, now)?;
            bump(db, &team)?;
            Ok(result)
        }
        _ => Err(FORBIDDEN),
    }
}

pub(super) fn bump(db: &Connection, team: &str) -> Result<()> {
    changed(db.execute(
        "UPDATE spaces SET revision=revision+1 WHERE id=? AND kind='shared'",
        [team],
    )?)
}

fn access(db: &Connection, team: &str, revision: i64, now: i64) -> Result<Response> {
    let members = rows(
        db,
        "SELECT m.id,m.actor_id,a.login FROM memberships m JOIN accounts a ON m.actor_id=a.actor_id
        WHERE m.space_id=? AND m.revoked_at IS NULL ORDER BY m.id",
        [team],
        |r| Ok(json!({"membershipId":text(r,0)?,"actorId":text(r,1)?,"login":text(r,2)?})),
    )?;
    let invitations = rows(
        db,
        "SELECT id,login,expires_at FROM invitations
        WHERE space_id=? AND outcome IS NULL AND expires_at>? ORDER BY id",
        params![team, now],
        |r| Ok(json!({"id":text(r,0)?,"login":text(r,1)?,"expiresAt":timestamp(r.get(2)?)?})),
    )?;
    let automations = rows(
        db,
        "SELECT actor_id,id,name,created_at FROM automations
        WHERE space_id=? AND revoked_at IS NULL ORDER BY id",
        [team],
        |r| {
            Ok(json!({
                "actorId": text(r, 0)?, "id": text(r, 1)?, "name": text(r, 2)?,
                "spaceId": team, "createdAt": timestamp(r.get(3)?)?,
            }))
        },
    )?;
    let mut body = serde_json::Map::with_capacity(4);
    body.insert("revision".to_owned(), Value::from(revision));
    body.insert("members".to_owned(), Value::Array(members));
    body.insert("invitations".to_owned(), Value::Array(invitations));
    body.insert("automations".to_owned(), Value::Array(automations));
    Ok(Response::Ok(Value::Object(body)))
}

fn change(
    owner: &Owner,
    team: &str,
    operation: Team,
    event: &mut Event,
    now: i64,
) -> Result<Response> {
    let db = &owner.db;
    match operation {
        Team::Access => Err(BAD_REQUEST),
        Team::Add(input) => {
            let login = security::login(&input.login).ok_or(BAD_REQUEST)?;
            let actor: String = db
                .query_row(
                    "SELECT actor_id FROM accounts WHERE login=?",
                    [&login],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(NOT_FOUND)?;
            event.subject = Some(actor.clone());
            if db.prepare_cached(
                "SELECT 1 FROM memberships WHERE space_id=? AND actor_id=? AND revoked_at IS NULL"
            )?.exists(params![team, actor])? {
                return Err(Error::new(409, "already_member"));
            }
            let membership = join(db, team, &actor, now)?;
            event.target = Some(membership.clone());
            event.grant = Some(membership.clone());
            Ok(Response::Created(
                json!({"actorId":actor,"login":login,"membershipId":membership}),
            ))
        }
        Team::Remove(membership) => {
            let actor: String = db
                .query_row(
                    "SELECT actor_id FROM memberships
                 WHERE id=? AND space_id=? AND revoked_at IS NULL",
                    params![membership, team],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(NOT_FOUND)?;
            event.subject = Some(actor);
            event.target = Some(membership.clone());
            event.grant = Some(membership.clone());
            owner.channels.revoke(Revoke::Member(&membership));
            changed(db.execute(
                "UPDATE memberships SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
                params![now, membership],
            )?)?;
            db.execute(
                "UPDATE tokens SET revoked_at=? WHERE actor_id=? AND space_id=?
                 AND membership_id=? AND revoked_at IS NULL",
                params![now, event.subject, team, membership],
            )?;
            Ok(Response::Done)
        }
        Team::Invite(input) => {
            let login = security::login(&input.login).ok_or(BAD_REQUEST)?;
            if db
                .prepare_cached("SELECT 1 FROM accounts WHERE login=?")?
                .exists([&login])?
            {
                return Err(Error::new(409, "account_exists"));
            }
            db.execute(
                "UPDATE invitations SET outcome='expired'
                 WHERE login=? AND outcome IS NULL AND expires_at<=?",
                params![login, now],
            )?;
            let invite = id();
            let (secret, digest) = Purpose::Invitation.issue();
            let end = now + 86400;
            let issued = db.execute(
                "INSERT INTO invitations(id,space_id,login,issuer_id,digest,created_at,expires_at)
                 VALUES (?,?,?,?,?,?,?)
                 ON CONFLICT(login) WHERE outcome IS NULL DO NOTHING",
                params![invite, team, login, event.initiator, digest, now, end],
            )?;
            if issued == 0 {
                return Err(Error::new(409, "login_reserved"));
            }
            event.target = Some(invite.clone());
            Ok(Response::Created(
                json!({"id":invite,"login":login,"expiresAt":timestamp(end)?,
                "inviteUrl":format!("{}/#invite={secret}",owner.origin)}),
            ))
        }
        Team::Cancel(invite) => {
            changed(db.execute(
                "UPDATE invitations SET outcome='cancelled'
                 WHERE space_id=? AND id=? AND outcome IS NULL AND expires_at>?",
                params![team, invite, now],
            )?)?;
            event.target = Some(invite);
            Ok(Response::Done)
        }
        Team::Automate(input) => {
            let name = name(&input.name)?;
            let actor = id();
            let token = id();
            let (secret, digest) = Purpose::Automation.issue();
            db.execute("INSERT INTO actors VALUES (?,'automation')", [&actor])?;
            if db.execute(
                "INSERT INTO automations(id,actor_id,space_id,name,digest,created_at)
                 VALUES (?,?,?,?,?,?)
                 ON CONFLICT(space_id,name) WHERE revoked_at IS NULL DO NOTHING",
                params![token, actor, team, name, digest, now],
            )? == 0
            {
                return Err(CONFLICT);
            }
            event.subject = Some(actor.clone());
            event.target = Some(token.clone());
            Ok(Response::Created(
                json!({"actorId":actor,"id":token,"spaceId":team,"name":name,
                "createdAt":timestamp(now)?,"token":secret}),
            ))
        }
        Team::Revoke(actor) => {
            let token: String = db
                .query_row(
                    "SELECT id FROM automations
                 WHERE space_id=? AND actor_id=? AND revoked_at IS NULL",
                    params![team, actor],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or(NOT_FOUND)?;
            event.subject = Some(actor);
            event.target = Some(token.clone());
            owner
                .channels
                .revoke(Revoke::Credential(Method::Automation, &token));
            changed(db.execute(
                "UPDATE automations SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
                params![now, token],
            )?)?;
            Ok(Response::Done)
        }
    }
}
