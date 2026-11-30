import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";

export const db = new DatabaseSync("data/date.db");
//settings for every connection
db.exec(`
  PRAGMA synchronous = NORMAL;
  PRAGMA busy_timeout = 5000;
  PRAGMA cache_size = -8000;   -- ~8MB cache
  PRAGMA temp_store = MEMORY;
`);

db.exec(
  readFileSync(
    new URL("../migrations/002_global_download_counter.sql", import.meta.url),
    "utf8",
  ),
);
