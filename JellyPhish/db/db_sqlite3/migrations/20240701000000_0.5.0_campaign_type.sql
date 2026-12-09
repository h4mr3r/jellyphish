
-- +goose Up
-- SQL in section 'Up' is executed when this migration is applied
ALTER TABLE campaigns ADD COLUMN type varchar(255) NOT NULL DEFAULT 'landing_page';
ALTER TABLE campaigns ADD COLUMN encryption_key varchar(255) NOT NULL DEFAULT '';

-- +goose Down
-- SQL section 'Down' is executed when this migration is rolled back
