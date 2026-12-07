-- name: GetStateVersion :one
SELECT version FROM state;

-- name: BumpState :one
SELECT bump_state(sqlc.arg(entity)::text, sqlc.arg(entity_key)::text)::bigint AS version;

-- name: ChangesSince :many
SELECT version, entity, entity_key FROM state_changes
WHERE version > sqlc.arg(after)::bigint ORDER BY version;

-- name: OldestChangeVersion :one
SELECT COALESCE(min(version), 0)::bigint FROM state_changes;

-- name: PruneChanges :execrows
DELETE FROM state_changes WHERE created_at < sqlc.arg(before)::timestamptz;
