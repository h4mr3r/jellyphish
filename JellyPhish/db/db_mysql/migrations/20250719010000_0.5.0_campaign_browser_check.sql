
-- +goose Up
ALTER TABLE campaigns ADD COLUMN browser_check BOOLEAN NOT NULL DEFAULT 0;

-- +goose Down
