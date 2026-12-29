-- Squashed fresh-install schema for the read-only Realm Directory.
-- The public index starts empty. Only explicit local maintenance confirms
-- public metadata; legacy source-ref rows must never be imported.

CREATE TYPE resource_kind AS ENUM ('realm');

-- Operator audit is operational history, not a public discovery index.
CREATE TYPE audit_event_kind AS ENUM (
    'admin_resource_upserted',
    'admin_resource_deleted',
    'expiry_purged'
);

CREATE TABLE directory_query_limits (
    bucket BYTEA PRIMARY KEY,
    until_at TIMESTAMPTZ NOT NULL,
    hits BIGINT NOT NULL CHECK (hits > 0)
);
CREATE INDEX directory_query_limits_expiry ON directory_query_limits (until_at);

CREATE TABLE directory_cursors (
    handle TEXT COLLATE "C" PRIMARY KEY,
    expires_ms BIGINT NOT NULL,
    reader TEXT COLLATE "C" NOT NULL,
    binding JSONB NOT NULL
);
CREATE INDEX directory_cursor_expiry ON directory_cursors (expires_ms);

CREATE INDEX directory_cursor_reader_expiry ON directory_cursors (reader, expires_ms);

-- The row lock orders revisions by commit, including concurrent writers.
-- Unlike a sequence, an uncommitted writer cannot appear below a published cut.
CREATE TABLE directory_revision (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    revision BIGINT NOT NULL DEFAULT 0
);
INSERT INTO directory_revision DEFAULT VALUES;

CREATE FUNCTION directory_fold(value TEXT) RETURNS TEXT
LANGUAGE SQL IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT normalize(lower(normalize(value) COLLATE "und-x-icu"));
$$;

CREATE TABLE directory_public_realm_entries (
    realm_id TEXT COLLATE "C" PRIMARY KEY,
    public_metadata JSONB,
    indexed_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    confirmed_public_at TIMESTAMPTZ,
    removed_at TIMESTAMPTZ,
    revision BIGINT NOT NULL,
    search_name TEXT GENERATED ALWAYS AS
        (directory_fold(public_metadata->>'display_name')) STORED,
    CONSTRAINT directory_public_realm_state CHECK (
        (confirmed_public_at IS NOT NULL AND removed_at IS NULL
         AND public_metadata IS NOT NULL AND jsonb_typeof(public_metadata) = 'object'
         AND public_metadata ? 'display_name'
         AND jsonb_typeof(public_metadata->'display_name') = 'string'
         AND btrim(public_metadata->>'display_name') <> '')
        OR (confirmed_public_at IS NULL AND removed_at IS NOT NULL AND public_metadata IS NULL)
    ),
    CONSTRAINT directory_public_realm_expiry_after_index
        CHECK (expires_at > indexed_at),
    CONSTRAINT directory_public_confirmation_before_index
        CHECK (confirmed_public_at IS NULL OR confirmed_public_at <= indexed_at)
);

CREATE FUNCTION stamp_directory_revision() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND
       (NEW.realm_id, NEW.public_metadata, NEW.indexed_at, NEW.expires_at,
        NEW.confirmed_public_at, NEW.removed_at) IS NOT DISTINCT FROM
       (OLD.realm_id, OLD.public_metadata, OLD.indexed_at, OLD.expires_at,
        OLD.confirmed_public_at, OLD.removed_at) THEN
        NEW.revision := OLD.revision;
    ELSE
        UPDATE directory_revision SET revision = revision + 1 RETURNING revision INTO STRICT NEW.revision;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER directory_entry_revision BEFORE INSERT OR UPDATE ON directory_public_realm_entries
    FOR EACH ROW EXECUTE FUNCTION stamp_directory_revision();

CREATE INDEX directory_public_realm_expiry_idx ON directory_public_realm_entries (expires_at);
CREATE INDEX directory_public_realm_active_idx ON directory_public_realm_entries (realm_id)
    WHERE removed_at IS NULL AND confirmed_public_at IS NOT NULL;

-- The database administrator may provision the shared extension in advance.
CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public;
CREATE INDEX directory_public_realm_display_name_trgm
    ON directory_public_realm_entries USING gin
        (search_name public.gin_trgm_ops)
    WHERE removed_at IS NULL AND confirmed_public_at IS NOT NULL;

-- Substrings shorter than a trigram still match anywhere in the name.
CREATE FUNCTION directory_short_terms(name TEXT) RETURNS TEXT[]
LANGUAGE SQL IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT ARRAY(SELECT substr(name, i, n)
        FROM generate_series(1, char_length(name)) i CROSS JOIN generate_series(1, 2) n
        WHERE i + n - 1 <= char_length(name));
$$;
CREATE INDEX directory_public_realm_short_terms
    ON directory_public_realm_entries USING gin (directory_short_terms(search_name))
    WHERE removed_at IS NULL AND confirmed_public_at IS NOT NULL;

CREATE TABLE admin_tokens (
    key_id TEXT COLLATE "C" PRIMARY KEY CHECK (key_id ~ '^[a-zA-Z0-9_.-]{1,128}$'),
    secret BYTEA NOT NULL CHECK (octet_length(secret) >= 32),
    label TEXT,
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX admin_tokens_active_idx
    ON admin_tokens (key_id)
    WHERE revoked_at IS NULL;

CREATE TABLE directory_audit (
    audit_id BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    kind audit_event_kind NOT NULL,
    resource_kind resource_kind,
    resource_id TEXT,
    actor_id TEXT,
    authenticated_credential_id TEXT,
    asserted_operator_localpart TEXT,
    authentication_method TEXT,
    detail JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_digest BYTEA CHECK (octet_length(prev_digest) = 32),
    audit_digest BYTEA NOT NULL CHECK (octet_length(audit_digest) = 32)
);

CREATE INDEX directory_audit_occurred_at_idx
    ON directory_audit (occurred_at DESC, audit_id DESC);

CREATE FUNCTION directory_audit_append_only()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'directory_audit is append-only; mutation forbidden by chained digest invariant';
END;
$$;

CREATE TRIGGER directory_audit_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON directory_audit
    FOR EACH STATEMENT
    EXECUTE FUNCTION directory_audit_append_only();
