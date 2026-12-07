-- name: InsertAudit :exec
INSERT INTO audit_log (actor, action, entity, entity_key, before, after, remote_addr)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: ListAudit :many
SELECT * FROM audit_log
WHERE sqlc.arg(before_id)::bigint = 0 OR id < sqlc.arg(before_id)::bigint
ORDER BY id DESC LIMIT sqlc.arg(max_rows)::int;

-- name: PruneAudit :execrows
DELETE FROM audit_log WHERE ts < sqlc.arg(before)::timestamptz;
