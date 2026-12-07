-- name: GetNotifySettings :one
SELECT data, version, updated_at, report_last_sent FROM notify_settings;

-- name: UpdateNotifySettings :one
UPDATE notify_settings SET data = sqlc.arg(data), version = version + 1, updated_at = now()
WHERE sqlc.arg(expected_version)::int = 0 OR version = sqlc.arg(expected_version)::int
RETURNING data, version, updated_at, report_last_sent;

-- name: SetReportLastSent :exec
UPDATE notify_settings SET report_last_sent = sqlc.arg(at);

-- name: ListAlerts :many
-- Sürenler ve son resolved_since içinde düzelenler, yeniden eskiye.
SELECT * FROM alerts WHERE resolved_at IS NULL OR resolved_at >= sqlc.arg(resolved_since)
ORDER BY resolved_at IS NULL DESC, last_seen DESC;

-- name: OpenAlerts :many
SELECT * FROM alerts WHERE resolved_at IS NULL OR (notified_at IS NOT NULL AND resolved_notified_at IS NULL);

-- name: UpsertAlert :one
-- Uyarıyı açar veya sürdüğünü kaydeder. Daha önce düzelmiş bir uyarı yeniden
-- başlarsa yeni bir olay sayılır (bildirim alanları sıfırlanır).
INSERT INTO alerts (key, kind, severity, title, detail, first_seen, last_seen)
VALUES (sqlc.arg(key), sqlc.arg(kind), sqlc.arg(severity), sqlc.arg(title), sqlc.arg(detail), sqlc.arg(at), sqlc.arg(at))
ON CONFLICT (key) DO UPDATE SET
    kind = EXCLUDED.kind, severity = EXCLUDED.severity, title = EXCLUDED.title, detail = EXCLUDED.detail,
    last_seen = EXCLUDED.last_seen,
    first_seen = CASE WHEN alerts.resolved_at IS NULL THEN alerts.first_seen ELSE EXCLUDED.first_seen END,
    notified_at = CASE WHEN alerts.resolved_at IS NULL THEN alerts.notified_at ELSE NULL END,
    resolved_notified_at = CASE WHEN alerts.resolved_at IS NULL THEN alerts.resolved_notified_at ELSE NULL END,
    resolved_at = NULL
RETURNING *;

-- name: ResolveAlert :exec
UPDATE alerts SET resolved_at = sqlc.arg(at) WHERE key = sqlc.arg(key) AND resolved_at IS NULL;

-- name: MarkAlertNotified :exec
UPDATE alerts SET notified_at = sqlc.arg(at) WHERE key = sqlc.arg(key);

-- name: MarkAlertResolvedNotified :exec
UPDATE alerts SET resolved_notified_at = sqlc.arg(at) WHERE key = sqlc.arg(key);

-- name: PruneAlerts :execrows
DELETE FROM alerts WHERE resolved_at IS NOT NULL AND resolved_at < sqlc.arg(before);

-- name: GetAlert :one
SELECT * FROM alerts WHERE key = $1;
