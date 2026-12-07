-- name: ListRules :many
SELECT * FROM rules ORDER BY priority, id;

-- name: GetRule :one
SELECT * FROM rules WHERE id = $1;

-- name: CreateRule :one
INSERT INTO rules (selector_type, selector, sid, selectors, policy_id, priority, locked, enabled, schedule, schedules, comment)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING *;

-- name: UpdateRule :one
UPDATE rules SET selector_type = sqlc.arg(selector_type), selector = sqlc.arg(selector), sid = sqlc.arg(sid),
    selectors = sqlc.arg(selectors),
    policy_id = sqlc.arg(policy_id), priority = sqlc.arg(priority), locked = sqlc.arg(locked),
    enabled = sqlc.arg(enabled), schedule = sqlc.arg(schedule), schedules = sqlc.arg(schedules), comment = sqlc.arg(comment),
    version = version + 1, updated_at = now()
WHERE id = sqlc.arg(id) AND (sqlc.arg(expected_version)::int = 0 OR version = sqlc.arg(expected_version)::int)
RETURNING *;

-- name: DeleteRule :execrows
DELETE FROM rules WHERE id = $1;

-- name: MaxRulePriority :one
SELECT COALESCE(max(priority), 0)::int FROM rules;

-- name: LockRules :exec
LOCK TABLE rules IN SHARE ROW EXCLUSIVE MODE;

-- name: SetRulePriority :execrows
UPDATE rules SET priority = $2, version = version + 1, updated_at = now()
WHERE id = $1 AND priority <> $2;
