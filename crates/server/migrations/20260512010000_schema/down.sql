-- Revert the squashed read-only Directory schema on a development database.
DROP TRIGGER IF EXISTS directory_audit_append_only ON directory_audit;
DROP FUNCTION IF EXISTS directory_audit_append_only();
DROP TABLE IF EXISTS directory_audit;
DROP TABLE IF EXISTS admin_tokens;
DROP TABLE IF EXISTS directory_query_limits;
DROP TABLE IF EXISTS directory_cursors;
-- Dropping the table removes its index. Other applications may use pg_trgm.
DROP TABLE IF EXISTS directory_public_realm_entries;
DROP FUNCTION IF EXISTS directory_short_terms(TEXT);
DROP FUNCTION IF EXISTS directory_fold(TEXT);
DROP FUNCTION IF EXISTS stamp_directory_revision();
DROP TABLE IF EXISTS directory_revision;
DROP TYPE IF EXISTS audit_event_kind;
DROP TYPE IF EXISTS resource_kind;
