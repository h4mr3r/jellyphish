
-- +goose Up
ALTER TABLE campaigns ADD COLUMN browser_check boolean NOT NULL DEFAULT 0;

-- +goose Down
