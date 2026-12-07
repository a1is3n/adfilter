-- name: UpsertDirectoryUser :exec
INSERT INTO directory_users (username, user_sid, groups, fetched_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (username) DO UPDATE SET user_sid = EXCLUDED.user_sid, groups = EXCLUDED.groups,
    fetched_at = EXCLUDED.fetched_at
WHERE directory_users.fetched_at <= EXCLUDED.fetched_at;

-- name: GetDirectoryUser :one
SELECT * FROM directory_users WHERE username = $1;

-- name: DeleteDirectoryUsersBefore :execrows
DELETE FROM directory_users WHERE fetched_at < $1;
