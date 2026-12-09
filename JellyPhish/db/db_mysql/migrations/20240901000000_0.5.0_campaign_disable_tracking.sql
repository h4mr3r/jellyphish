
-- +goose Up
ALTER TABLE campaigns ADD COLUMN disable_tracking BOOLEAN NOT NULL DEFAULT 0;

-- +goose Down
