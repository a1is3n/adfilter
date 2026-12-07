-- name: ListListEntries :many
SELECT e.*, COALESCE(array_agg(lp.policy_id ORDER BY lp.policy_id) FILTER (WHERE lp.policy_id IS NOT NULL), '{}')::int[] AS policy_ids
FROM list_entries e
LEFT JOIN list_entry_policies lp ON lp.entry_id = e.id
GROUP BY e.id ORDER BY e.id;

-- name: GetListEntry :one
SELECT e.*, COALESCE(array_agg(lp.policy_id ORDER BY lp.policy_id) FILTER (WHERE lp.policy_id IS NOT NULL), '{}')::int[] AS policy_ids
FROM list_entries e
LEFT JOIN list_entry_policies lp ON lp.entry_id = e.id
WHERE e.id = $1
GROUP BY e.id;

-- name: CreateListEntry :one
INSERT INTO list_entries (kind, domain, scope, note, created_by, expires_at)
VALUES ($1, $2, $3, $4, $5, $6) RETURNING id;

-- name: UpdateListEntry :execrows
UPDATE list_entries SET kind = sqlc.arg(kind), domain = sqlc.arg(domain), scope = sqlc.arg(scope),
    note = sqlc.arg(note), expires_at = sqlc.narg(expires_at), expired = false,
    version = version + 1, updated_at = now()
WHERE id = sqlc.arg(id) AND (sqlc.arg(expected_version)::int = 0 OR version = sqlc.arg(expected_version)::int);

-- name: DeleteListEntry :execrows
DELETE FROM list_entries WHERE id = $1;

-- name: ClearListEntryPolicies :exec
DELETE FROM list_entry_policies WHERE entry_id = $1;

-- name: AddListEntryPolicy :exec
INSERT INTO list_entry_policies (entry_id, policy_id) VALUES ($1, $2) ON CONFLICT DO NOTHING;

-- name: ExpireListEntries :many
-- Süresi dolan girdileri işaretler (her biri bir kez döner).
UPDATE list_entries SET expired = true, updated_at = now()
WHERE NOT expired AND expires_at IS NOT NULL AND expires_at <= sqlc.arg(now)::timestamptz
RETURNING id;

-- name: OrphanListEntries :many
-- Kapsamı politika listesi olup hiçbir politikası kalmamış girdiler.
SELECT e.id FROM list_entries e
WHERE e.scope = 'policies' AND NOT EXISTS (SELECT 1 FROM list_entry_policies lp WHERE lp.entry_id = e.id)
ORDER BY e.id;

-- name: ListPolicyIDs :many
SELECT id FROM policies ORDER BY id;
