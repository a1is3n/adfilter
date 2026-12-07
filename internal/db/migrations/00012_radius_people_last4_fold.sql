-- +goose Up
-- Son 4 karakter araması büyük/küçük harf duyarsız: kullanıcı adı olduğu gibi
-- saklanır ("AB12CD"), karşılaştırma iki tarafta da adfilter_fold ile
-- katlanır. 00011'deki indeks katlanmamış ifade üzerindeydi.
DROP INDEX radius_people_last4;
CREATE INDEX radius_people_last4 ON radius_people (adfilter_fold(right(username, 4)));

-- +goose Down
DROP INDEX radius_people_last4;
CREATE INDEX radius_people_last4 ON radius_people (right(username, 4));
