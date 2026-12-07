-- name: CreateNodeToken :one
INSERT INTO node_tokens (name, token_hash, created_by) VALUES ($1, $2, $3) RETURNING *;

-- name: GetNodeToken :one
SELECT * FROM node_tokens WHERE id = $1;

-- name: ListNodeTokens :many
SELECT * FROM node_tokens ORDER BY id;

-- name: RevokeNodeToken :one
UPDATE node_tokens SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL RETURNING *;

-- name: TouchNodeToken :exec
UPDATE node_tokens SET last_seen_at = now(), last_version = $2, last_addr = $3 WHERE id = $1;

-- name: SetNodeTokenHash :exec
UPDATE node_tokens SET token_hash = $2 WHERE id = $1;
