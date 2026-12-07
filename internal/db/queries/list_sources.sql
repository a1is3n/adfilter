-- name: ListSources :many
SELECT s.*, c.name AS category_name, c.sha256 AS category_sha256, c.domain_count AS category_count
FROM list_sources s JOIN categories c ON c.id = s.category_id ORDER BY c.name;

-- name: GetSource :one
SELECT s.*, c.name AS category_name, c.sha256 AS category_sha256, c.domain_count AS category_count
FROM list_sources s JOIN categories c ON c.id = s.category_id WHERE s.id = $1;

-- name: CreateSource :one
INSERT INTO list_sources (category_id, kind, url, interval_seconds) VALUES ($1, $2, $3, $4) RETURNING *;

-- name: UpdateSourceSettings :one
UPDATE list_sources SET url = sqlc.arg(url), interval_seconds = sqlc.arg(interval_seconds),
    enabled = sqlc.arg(enabled), version = version + 1, updated_at = now()
WHERE id = sqlc.arg(id) AND (sqlc.arg(expected_version)::int = 0 OR version = sqlc.arg(expected_version)::int)
RETURNING *;

-- name: DeleteSource :execrows
DELETE FROM list_sources WHERE id = $1;

-- name: RequestSourceRefresh :exec
UPDATE list_sources SET last_attempt_at = NULL WHERE id = $1;

-- name: RecordSourceAttempt :exec
-- Güncelleyicinin sonucu: status, hata ve (başarıda) önbellek doğrulayıcıları.
UPDATE list_sources SET last_attempt_at = sqlc.arg(at), status = sqlc.arg(status), last_error = sqlc.arg(last_error),
    last_success_at = CASE WHEN sqlc.arg(success)::bool THEN sqlc.arg(at) ELSE last_success_at END,
    etag = CASE WHEN sqlc.arg(success)::bool THEN sqlc.arg(etag) ELSE etag END,
    last_modified = CASE WHEN sqlc.arg(success)::bool THEN sqlc.arg(last_modified) ELSE last_modified END,
    pending_sha = sqlc.arg(pending_sha), pending_count = sqlc.arg(pending_count), pending_reason = sqlc.arg(pending_reason),
    fail_count = CASE WHEN sqlc.arg(status)::text = 'error' THEN fail_count + 1 ELSE 0 END
WHERE id = sqlc.arg(id);

-- name: PendingHashes :many
SELECT pending_sha FROM list_sources WHERE pending_sha <> '';

-- name: UpdateCategoryBlockResponse :one
UPDATE categories SET block_response = sqlc.arg(block_response), version = version + 1, updated_at = now()
WHERE id = sqlc.arg(id) RETURNING *;
