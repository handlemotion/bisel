ALTER TABLE render ADD COLUMN request_key TEXT;

CREATE UNIQUE INDEX render_owner_request_key_idx ON render (owner_id, request_key);
