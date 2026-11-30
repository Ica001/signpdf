import { DatabaseSync } from "node:sqlite";

export const db = new DatabaseSync("data/date.db");
//settings for every connection
db.exec(`
  PRAGMA synchronous = NORMAL;
  PRAGMA busy_timeout = 5000;
  PRAGMA cache_size = -8000;   -- ~8MB cache
  PRAGMA temp_store = MEMORY;
`);
