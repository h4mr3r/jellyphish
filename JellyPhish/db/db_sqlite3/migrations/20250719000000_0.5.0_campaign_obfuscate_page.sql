
-- +goose Up
ALTER TABLE campaigns ADD COLUMN obfuscate_page boolean NOT NULL DEFAULT 0;

-- +goose Down
