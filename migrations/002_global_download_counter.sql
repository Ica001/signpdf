CREATE TABLE IF NOT EXISTS global_download_counter (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  count INTEGER NOT NULL DEFAULT 0 CHECK (count >= 0)
);

INSERT INTO global_download_counter (id, count)
VALUES (1, 0)
ON CONFLICT(id) DO NOTHING;
