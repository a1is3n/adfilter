-- name: ListPolicies :many
SELECT p.*, COALESCE(array_agg(c.name ORDER BY c.name) FILTER (WHERE c.name IS NOT NULL), '{}')::text[] AS categories
FROM policies p
LEFT JOIN policy_categories pc ON pc.policy_id = p.id
LEFT JOIN categories c ON c.id = pc.category_id
GROUP BY p.id ORDER BY p.id;

-- name: GetPolicy :one
SELECT p.*, COALESCE(array_agg(c.name ORDER BY c.name) FILTER (WHERE c.name IS NOT NULL), '{}')::text[] AS categories
FROM policies p
LEFT JOIN policy_categories pc ON pc.policy_id = p.id
LEFT JOIN categories c ON c.id = pc.category_id
WHERE p.id = $1
GROUP BY p.id;

-- name: CreatePolicy :one
INSERT INTO policies (name, block_response, safesearch, allowlist_only)
VALUES ($1, $2, $3, $4) RETURNING id;

-- name: UpdatePolicy :execrows
UPDATE policies SET name = sqlc.arg(name), block_response = sqlc.arg(block_response),
    safesearch = sqlc.arg(safesearch), allowlist_only = sqlc.arg(allowlist_only),
    version = version + 1, updated_at = now()
WHERE id = sqlc.arg(id) AND (sqlc.arg(expected_version)::int = 0 OR version = sqlc.arg(expected_version)::int);

-- name: ClearPolicyCategories :exec
DELETE FROM policy_categories WHERE policy_id = $1;

-- name: AddPolicyCategory :execrows
INSERT INTO policy_categories (policy_id, category_id)
SELECT sqlc.arg(policy_id), id FROM categories WHERE name = sqlc.arg(category_name)
ON CONFLICT DO NOTHING;

-- name: DeletePolicy :execrows
DELETE FROM policies WHERE id = $1;

-- name: PolicyRuleRefs :many
SELECT id FROM rules WHERE policy_id = $1 ORDER BY id;
