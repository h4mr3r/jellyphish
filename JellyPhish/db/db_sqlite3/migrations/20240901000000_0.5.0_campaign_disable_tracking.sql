
-- +goose Up
ALTER TABLE campaigns ADD COLUMN disable_tracking boolean NOT NULL DEFAULT 0;

-- +goose Down
