CREATE TABLE render (
  id TEXT PRIMARY KEY NOT NULL,
  owner_id TEXT NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  frame_start INTEGER NOT NULL,
  frame_end INTEGER NOT NULL CHECK (frame_end >= frame_start),
  manifest TEXT NOT NULL CHECK (json_valid(manifest)),
  created_at TEXT NOT NULL
);

CREATE INDEX render_owner_created_idx ON render (owner_id, created_at DESC, id DESC);
