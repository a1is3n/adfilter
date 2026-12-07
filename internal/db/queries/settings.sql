-- name: GetSettings :one
SELECT data, version, updated_at FROM settings;

-- name: UpdateSettings :one
UPDATE settings SET data = sqlc.arg(data), version = version + 1, updated_at = now()
WHERE sqlc.arg(expected_version)::int = 0 OR version = sqlc.arg(expected_version)::int
RETURNING data, version, updated_at;
