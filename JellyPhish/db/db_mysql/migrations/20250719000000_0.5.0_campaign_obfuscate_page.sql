
-- +goose Up
ALTER TABLE campaigns ADD COLUMN obfuscate_page BOOLEAN NOT NULL DEFAULT 0;

-- +goose Down
