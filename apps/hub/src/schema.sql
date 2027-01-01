CREATE TABLE actors (
    id TEXT PRIMARY KEY CHECK(length(id) = 32 AND octet_length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    kind TEXT NOT NULL CHECK(kind IN ('human', 'automation'))
) STRICT;

CREATE TABLE accounts (
    actor_id TEXT PRIMARY KEY REFERENCES actors(id),
    login TEXT NOT NULL UNIQUE CHECK(length(login) BETWEEN 1 AND 64 AND octet_length(login) = length(login) AND login GLOB '[a-z0-9]*' AND login NOT GLOB '*[^a-z0-9._-]*'),
    phc TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1 CHECK(revision > 0)
) STRICT;

CREATE TABLE hub_metadata (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    store_id TEXT NOT NULL CHECK(length(store_id) = 32 AND octet_length(store_id) = 32 AND store_id NOT GLOB '*[^0-9a-f]*'),
    history_id TEXT NOT NULL CHECK(length(history_id) = 32 AND octet_length(history_id) = 32 AND history_id NOT GLOB '*[^0-9a-f]*'),
    admin_actor_id TEXT NOT NULL REFERENCES accounts(actor_id)
) STRICT;

CREATE TABLE spaces (
    id TEXT PRIMARY KEY CHECK(length(id) = 32 AND octet_length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    kind TEXT NOT NULL,
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 80),
    owner_id TEXT UNIQUE REFERENCES accounts(actor_id),
    revision INTEGER NOT NULL DEFAULT 1 CHECK(revision BETWEEN 1 AND 9007199254740991),
    CHECK((kind = 'personal' AND owner_id IS NOT NULL AND name = 'Personal')
       OR (kind = 'shared' AND owner_id IS NULL))
) STRICT;
CREATE UNIQUE INDEX team_names ON spaces(name) WHERE kind = 'shared';

CREATE TABLE sites (
    id TEXT PRIMARY KEY CHECK(length(id) = 32 AND octet_length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    space_id TEXT NOT NULL REFERENCES spaces(id),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 80),
    profile TEXT NOT NULL UNIQUE CHECK(length(profile) BETWEEN 1 AND 48 AND octet_length(profile) = length(profile) AND profile GLOB '[a-z]*' AND profile NOT GLOB '*[^a-z0-9-]*'),
    engine_fingerprint BLOB NOT NULL UNIQUE CHECK(length(engine_fingerprint) = 32)
) STRICT;
CREATE INDEX space_sites ON sites(space_id, id);

CREATE TABLE memberships (
    id TEXT PRIMARY KEY CHECK(length(id) = 32 AND octet_length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    space_id TEXT NOT NULL REFERENCES spaces(id),
    actor_id TEXT NOT NULL REFERENCES accounts(actor_id),
    granted_at INTEGER NOT NULL,
    revoked_at INTEGER,
    UNIQUE(id, actor_id, space_id)
) STRICT;
CREATE UNIQUE INDEX active_members ON memberships(space_id, actor_id) WHERE revoked_at IS NULL;
CREATE INDEX member_spaces ON memberships(actor_id) WHERE revoked_at IS NULL;

CREATE TABLE invitations (
    id TEXT PRIMARY KEY CHECK(length(id) = 32 AND octet_length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    space_id TEXT NOT NULL REFERENCES spaces(id),
    login TEXT NOT NULL CHECK(length(login) BETWEEN 1 AND 64 AND octet_length(login) = length(login) AND login GLOB '[a-z0-9]*' AND login NOT GLOB '*[^a-z0-9._-]*'),
    issuer_id TEXT NOT NULL REFERENCES accounts(actor_id),
    digest BLOB NOT NULL UNIQUE CHECK(length(digest) = 32),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK(expires_at = created_at + 86400),
    outcome TEXT CHECK(outcome IN ('accepted', 'cancelled', 'expired'))
) STRICT;
CREATE UNIQUE INDEX reserved_logins ON invitations(login) WHERE outcome IS NULL;
CREATE INDEX open_invitations ON invitations(space_id, expires_at) WHERE outcome IS NULL;

CREATE TABLE tokens (
    id TEXT PRIMARY KEY CHECK(length(id) = 32 AND octet_length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    actor_id TEXT NOT NULL,
    space_id TEXT NOT NULL,
    membership_id TEXT NOT NULL,
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 80),
    digest BLOB NOT NULL UNIQUE CHECK(length(digest) = 32),
    created_at INTEGER NOT NULL,
    revoked_at INTEGER,
    FOREIGN KEY(membership_id, actor_id, space_id) REFERENCES memberships(id, actor_id, space_id)
) STRICT;
CREATE UNIQUE INDEX token_names ON tokens(actor_id, space_id, name) WHERE revoked_at IS NULL;

CREATE TABLE automations (
    id TEXT PRIMARY KEY CHECK(length(id) = 32 AND octet_length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    actor_id TEXT NOT NULL UNIQUE REFERENCES actors(id),
    space_id TEXT NOT NULL REFERENCES spaces(id),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 80),
    digest BLOB NOT NULL UNIQUE CHECK(length(digest) = 32),
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;
CREATE UNIQUE INDEX automation_names ON automations(space_id, name) WHERE revoked_at IS NULL;

CREATE TABLE ssh_keys (
    id TEXT PRIMARY KEY CHECK(length(id) = 32 AND octet_length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    actor_id TEXT NOT NULL REFERENCES accounts(actor_id),
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;
CREATE UNIQUE INDEX registered_keys ON ssh_keys(public_key) WHERE revoked_at IS NULL;
CREATE INDEX actor_keys ON ssh_keys(actor_id) WHERE revoked_at IS NULL;

CREATE TABLE access_events (
    sequence INTEGER PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    history_id TEXT NOT NULL,
    initiator TEXT NOT NULL,
    credential_kind TEXT,
    credential_id TEXT,
    action TEXT NOT NULL,
    space_id TEXT,
    target_id TEXT,
    subject_id TEXT,
    attempt_id TEXT,
    grant_id TEXT,
    result TEXT NOT NULL,
    reason TEXT NOT NULL,
    suppressed INTEGER NOT NULL DEFAULT 0 CHECK(suppressed >= 0)
) STRICT;
