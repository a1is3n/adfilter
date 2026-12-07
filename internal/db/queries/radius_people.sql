-- name: UpsertRadiusPerson :one
-- Boş display_name bilinen adı silmez. last_seen saatte bir yazılır (her
-- tazelemede satır yazılmasın).
INSERT INTO radius_people (username, display_name, groups, last_seen)
VALUES ($1, $2, $3, $4)
ON CONFLICT (username) DO UPDATE SET
    display_name = COALESCE(NULLIF(EXCLUDED.display_name, ''), radius_people.display_name),
    groups = EXCLUDED.groups,
    last_seen = GREATEST(radius_people.last_seen, EXCLUDED.last_seen)
WHERE (EXCLUDED.display_name <> '' AND EXCLUDED.display_name <> radius_people.display_name)
    OR EXCLUDED.groups <> radius_people.groups
    OR radius_people.last_seen < EXCLUDED.last_seen - interval '1 hour'
RETURNING id;

-- name: GetRadiusPersonByUsername :one
SELECT * FROM radius_people WHERE username = $1;

-- name: GetRadiusPerson :one
SELECT * FROM radius_people WHERE id = $1;

-- name: LookupRadiusPeople :many
SELECT * FROM radius_people WHERE username = ANY(sqlc.arg(usernames)::text[]);

-- name: PruneRadiusPeople :execrows
DELETE FROM radius_people WHERE last_seen < $1;

-- name: SearchRadiusPeopleByName :many
-- Ad parçaları: patterns store.FoldName ile katlanmış ve LIKE için kaçışlı
-- "%parça%" kalıplarıdır; first (en uzun) trigram indeksiyle aranır, hepsi
-- geçmelidir. last4 boş değilse kullanıcı adının katlanmış son 4 karakteri
-- de tutmalı (last4 store.FoldName ile katlanmış gelir).
SELECT username FROM radius_people
WHERE name_fold LIKE sqlc.arg(first)::text
  AND name_fold LIKE ALL (sqlc.arg(patterns)::text[])
  AND (sqlc.arg(last4)::text = '' OR adfilter_fold(right(username, 4)) = sqlc.arg(last4)::text)
ORDER BY last_seen DESC
LIMIT sqlc.arg(lim);

-- name: SearchRadiusPeopleByLast4 :many
SELECT username FROM radius_people
WHERE adfilter_fold(right(username, 4)) = sqlc.arg(last4)::text
ORDER BY last_seen DESC
LIMIT sqlc.arg(lim);
