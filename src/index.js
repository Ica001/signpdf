import { Hono } from "hono";
import { cors } from "hono/cors";
import { serve } from "@hono/node-server";
import {
  createHmac,
  randomBytes,
  scrypt as scryptCallback,
  timingSafeEqual,
} from "node:crypto";
import { promisify } from "node:util";
import { authMiddleware, getToken } from "./auth/index.js";
import { db } from "./db.js";

const scrypt = promisify(scryptCallback);
const app = new Hono();
app.use(
  "*",
  cors({
    origin: "http://localhost:5173",
    allowHeaders: ["Content-Type", "Authorization"],
    allowMethods: ["GET", "POST", "OPTIONS"],
    exposeHeaders: ["X-Access-Token"],
  }),
);
app.use("*", authMiddleware);

app.get("/", (c) => c.json({ ok: true }));

app.post("/webhook/paddle", async (c) => {
  const webhookSecret = process.env.PADDLE_WEBHOOK_SECRET;
  if (!webhookSecret) {
    console.error("PADDLE_WEBHOOK_SECRET nu este configurat.");
    return c.json({ error: "Webhook neconfigurat." }, 503);
  }

  const rawBody = await c.req.text();
  const signatureHeader = c.req.header("Paddle-Signature") ?? "";
  const signatureParts = Object.fromEntries(
    signatureHeader.split(";").map((part) => {
      const [key, ...valueParts] = part.trim().split("=");
      return [key, valueParts.join("=")];
    }),
  );
  const timestamp = Number(signatureParts.ts);
  const signature = signatureParts.h1;
  const expectedSignature = createHmac("sha256", webhookSecret)
    .update(`${signatureParts.ts}:${rawBody}`)
    .digest();
  const receivedSignature =
    typeof signature === "string" && /^[\da-f]{64}$/i.test(signature)
      ? Buffer.from(signature, "hex")
      : Buffer.alloc(0);

  if (
    !Number.isInteger(timestamp) ||
    Math.abs(Date.now() / 1000 - timestamp) > 5 * 60 ||
    receivedSignature.length !== expectedSignature.length ||
    !timingSafeEqual(receivedSignature, expectedSignature)
  ) {
    return c.json({ error: "Semnătură webhook invalidă." }, 401);
  }

  let event;
  try {
    event = JSON.parse(rawBody);
  } catch {
    return c.json({ error: "Payload JSON invalid." }, 400);
  }

  if (!event || typeof event !== "object") {
    return c.json({ error: "Payload webhook invalid." }, 400);
  }

  if (event.event_type !== "transaction.completed") {
    return c.json({ received: true });
  }

  const userId = Number(event.data?.custom_data?.user_id);
  const items = event.data?.items;
  if (!Number.isSafeInteger(userId) || userId <= 0) {
    console.error("Paddle payment fără un user_id valid în data.custom_data.");
    return c.json({ error: "user_id lipsește sau este invalid." }, 400);
  }

  if (
    !Array.isArray(items) ||
    items.length === 0 ||
    items.some(
      (item) => !Number.isSafeInteger(item.quantity) || item.quantity <= 0,
    )
  ) {
    return c.json({ error: "Cantitatea din tranzacție este invalidă." }, 400);
  }

  const tokensToAdd = items.reduce((total, item) => total + item.quantity, 0);
  if (!Number.isSafeInteger(tokensToAdd)) {
    return c.json({ error: "Cantitatea totală este invalidă." }, 400);
  }

  const result = db
    .prepare("UPDATE users SET tokens = COALESCE(tokens, 0) + ? WHERE id = ?")
    .run(tokensToAdd, userId);

  if (result.changes === 0) {
    console.error(`Utilizatorul ${userId} nu există pentru plata Paddle.`);
    return c.json({ error: "Utilizatorul asociat plății nu există." }, 404);
  }

  console.log(
    `Paddle: user ${userId} a primit ${tokensToAdd} token(uri).`,
  );
  return c.json({ received: true });
});

app.get("/me", (c) => {
  const userId = Number(c.get("userId"));
  const user = db
    .prepare("SELECT COALESCE(tokens, 0) AS tokens FROM users WHERE id = ?")
    .get(userId);

  if (!user) {
    return c.json({ error: "Utilizatorul nu există." }, 404);
  }

  return c.json({ ok: true, userId, tokens: user.tokens });
});

app.post("/tokens/use", (c) => {
  const userId = Number(c.get("userId"));
  const result = db
    .prepare(
      "UPDATE users SET tokens = tokens - 1 WHERE id = ? AND COALESCE(tokens, 0) > 0",
    )
    .run(userId);

  if (result.changes === 0) {
    const user = db.prepare("SELECT 1 FROM users WHERE id = ?").get(userId);
    if (!user) {
      return c.json({ error: "Utilizatorul nu există." }, 404);
    }

    return c.json(
      {
        code: "TOKENS_REQUIRED",
        message: "Nu mai ai tokeni. Cumpără un pachet pentru a continua.",
      },
      402,
    );
  }

  const user = db
    .prepare("SELECT COALESCE(tokens, 0) AS tokens FROM users WHERE id = ?")
    .get(userId);
  return c.json({ ok: true, tokens: user.tokens });
});

app.post("/user", async (c) => {
  const { email, password } = await c.req.json();
  const salt = randomBytes(16);
  const derivedKey = await scrypt(password, salt, 64);
  const passwordHash = `scrypt$${salt.toString("hex")}$${derivedKey.toString("hex")}`;
  try {
    db.prepare("INSERT INTO users (email, password) VALUES (?, ?)").run(
      email.trim(),
      passwordHash,
    );
  } catch (error) {
    if (
      typeof error === "object" &&
      error !== null &&
      "errcode" in error &&
      error.errcode === 2067
    ) {
      return c.json({ code: "EMAIL_ALREADY_EXISTS" }, 409);
    }
    throw error;
  }

  return c.json({ ok: true });
});

app.post("/login", async (c) => {
  // 1. Citește datele de autentificare.
  const { email, password } = await c.req.json();

  // 2. Caută utilizatorul după email.
  const user = db
    .prepare(
      "SELECT id, email, password, COALESCE(tokens, 0) AS tokens FROM users WHERE email = ?",
    )
    .get(email.trim());

  if (!user) {
    return c.json({ code: "ACCOUNT_NOT_FOUND" }, 404);
  }

  // 3. Extrage saltul și hash-ul salvate la crearea contului.
  const passwordParts = user.password.split("$");
  const [, saltHex, storedHashHex] = passwordParts;
  if (
    passwordParts.length !== 3 ||
    passwordParts[0] !== "scrypt" ||
    !/^[\da-f]{32}$/i.test(saltHex ?? "") ||
    !/^[\da-f]{128}$/i.test(storedHashHex ?? "")
  ) {
    console.error(`Hash-ul parolei este invalid pentru userul ${user.id}.`);
    return c.json(
      { error: "Datele de autentificare ale contului sunt invalide." },
      500,
    );
  }

  const salt = Buffer.from(saltHex, "hex");
  const storedHash = Buffer.from(storedHashHex, "hex");

  // 4. Hash-uiește parola primită cu același salt și compară rezultatele.
  const passwordHash = await scrypt(password, salt, storedHash.length);
  if (!timingSafeEqual(storedHash, passwordHash)) {
    return c.json({ error: "Email sau parolă incorectă." }, 401);
  }

  // 5. Emite un access token și returnează datele utilizatorului.
  return c.json({
    ok: true,
    user: { id: user.id, email: user.email, tokens: user.tokens },
    token: getToken(user.id),
  });
});

const server = serve({ fetch: app.fetch, port: 3000, hostname: "0.0.0.0" });
console.log("Server pe :3000");

const stop = () => {
  server.close();
  db.close();
  process.exit(0);
};

process.on("SIGINT", stop);
process.on("SIGTERM", stop);
