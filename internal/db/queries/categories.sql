-- name: ListCategories :many
SELECT * FROM categories ORDER BY name;

-- name: GetCategory :one
SELECT * FROM categories WHERE id = $1;

-- name: GetCategoryByName :one
SELECT * FROM categories WHERE name = $1;

-- name: CreateCategory :one
INSERT INTO categories (name, description, builtin) VALUES ($1, $2, $3) RETURNING *;

-- name: UpdateCategoryDescription :one
UPDATE categories SET description = sqlc.arg(description), version = version + 1, updated_at = now()
WHERE id = sqlc.arg(id) AND (sqlc.arg(expected_version)::int = 0 OR version = sqlc.arg(expected_version)::int)
RETURNING *;

-- name: SetCategoryList :one
UPDATE categories SET sha256 = $2, domain_count = $3, list_updated_at = now(),
    version = version + 1, updated_at = now()
WHERE id = $1 RETURNING *;

-- name: DeleteCategory :execrows
DELETE FROM categories WHERE id = $1;

-- name: CategoryPolicyRefs :many
SELECT policy_id FROM policy_categories WHERE category_id = $1 ORDER BY policy_id;

-- name: CategoryHashes :many
SELECT sha256 FROM categories WHERE sha256 <> '';
