-- name: ListSessions :many
SELECT * FROM sessions ORDER BY ip;

-- name: GetSessionForUpdate :one
SELECT * FROM sessions WHERE ip = $1 FOR UPDATE;

-- name: UpsertSession :exec
INSERT INTO sessions (ip, username, user_sid, groups, source, last_seen)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (ip) DO UPDATE SET username = EXCLUDED.username, user_sid = EXCLUDED.user_sid,
    groups = EXCLUDED.groups, source = EXCLUDED.source, last_seen = EXCLUDED.last_seen;

-- name: TouchSessions :exec
UPDATE sessions SET last_seen = t.last_seen
FROM (SELECT unnest(sqlc.arg(ips)::inet[]) AS ip, unnest(sqlc.arg(times)::timestamptz[]) AS last_seen) AS t
WHERE sessions.ip = t.ip AND sessions.last_seen < t.last_seen;

-- name: DeleteSession :execrows
DELETE FROM sessions WHERE ip = $1;

-- name: DeleteSessionsBefore :many
DELETE FROM sessions WHERE last_seen < $1 RETURNING ip;

-- name: GetSession :one
SELECT * FROM sessions WHERE ip = $1;
