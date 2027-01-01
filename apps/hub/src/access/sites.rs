use rusqlite::OptionalExtension;

use super::{
    Owner,
    contract::{BAD_REQUEST, NOT_FOUND, Response, Result},
    identity::{Identity, Method},
};
use crate::{audit::Event, security, sites::Selection};

impl Owner {
    pub(super) fn list_sites(
        &self,
        user: &Identity,
        space: String,
        event: &mut Event,
    ) -> Result<Response> {
        if !self
            .db
            .prepare_cached("SELECT 1 FROM spaces WHERE id=?")?
            .exists([&space])?
        {
            return Err(NOT_FOUND);
        }
        event.locate(&space, &space);
        let grant = user.grant(&self.db, &space)?;
        event.grant = Some(grant.clone());
        let membership = (user.method == Method::Session).then_some(grant);
        let mut query = self
            .db
            .prepare_cached("SELECT id,name FROM sites WHERE space_id=? ORDER BY id")?;
        let rows = query.query_map([&space], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let list = self.sites.list(&self.clock, space, membership, rows)?;
        Ok(Response::Sites(list))
    }

    pub(super) fn validate_site(
        &self,
        user: &Identity,
        space: &str,
        site: &str,
        request: Selection,
        event: &mut Event,
    ) -> Result<Response> {
        let Some(owner_space): Option<String> = self
            .db
            .prepare_cached("SELECT space_id FROM sites WHERE id=?")?
            .query_row([site], |row| row.get(0))
            .optional()?
        else {
            if self
                .db
                .prepare_cached("SELECT 1 FROM spaces WHERE id=?")?
                .exists([space])?
            {
                event.space = Some(space.to_owned());
                event.grant = None;
            }
            return Err(NOT_FOUND);
        };
        event.locate(&owner_space, site);
        if owner_space != space {
            return Err(NOT_FOUND);
        }
        let grant = user.grant(&self.db, space)?;
        match (user.method, &request.membership_id) {
            (Method::Session, Some(id)) if security::valid_id(id) => {
                if id != &grant {
                    return Err(NOT_FOUND);
                }
            }
            (Method::Personal | Method::Automation, None) => {}
            _ => return Err(BAD_REQUEST),
        }
        event.grant = Some(grant);
        self.sites
            .validate(&self.clock, space, site, &request)
            .map(Response::Validation)
    }
}
