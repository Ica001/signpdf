import { Hono } from "hono";

export function createIncrementRouter(db) {
  const router = new Hono();

  router.post("/increment", (c) => {
    const result = db
      .prepare(
        "UPDATE global_download_counter SET count = count + 1 WHERE id = 1 RETURNING count",
      )
      .get();

    if (!result) {
      console.error("Rândul global al contorului lipsește; aplică migrarea 002.");
      return c.json({ error: "Contorul global nu este inițializat." }, 500);
    }

    return c.json({ count: String(result.count) });
  });

  return router;
}
