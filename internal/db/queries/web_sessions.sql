-- name: CreateWebSession :exec
INSERT INTO web_sessions (id_hash, username, user_sid, display_name, permissions, method, csrf_token,
    remote_addr, user_agent, created_at, last_seen, checked_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10, $10, $11);

-- name: GetWebSession :one
SELECT * FROM web_sessions WHERE id_hash = $1;

-- name: TouchWebSession :exec
UPDATE web_sessions SET last_seen = $2 WHERE id_hash = $1;

-- name: RecheckWebSession :exec
UPDATE web_sessions SET permissions = $2, display_name = $3, checked_at = $4 WHERE id_hash = $1;

-- name: DeleteWebSession :execrows
DELETE FROM web_sessions WHERE id_hash = $1;

-- name: ListWebSessions :many
SELECT * FROM web_sessions WHERE expires_at > $1 AND last_seen > $2 ORDER BY last_seen DESC;

-- name: PruneWebSessions :execrows
DELETE FROM web_sessions WHERE expires_at <= $1 OR last_seen <= $2;
