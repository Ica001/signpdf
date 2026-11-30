import { createHmac, timingSafeEqual } from "node:crypto";

const tokenSecret = process.env.JWT_SECRET;
if (
  !tokenSecret ||
  tokenSecret === "replace-with-a-random-secret-at-least-32-bytes-long" ||
  Buffer.byteLength(tokenSecret) < 32
) {
  throw new Error("JWT_SECRET trebuie definit în .env cu cel puțin 32 de octeți.");
}

const accessTokenLifetime = 15 * 60;
const publicPaths = new Set([
  "/",
  "/user",
  "/login",
  "/webhook/paddle",
  "/increment",
]);

function signToken(payload) {
  const header = Buffer.from(
    JSON.stringify({ alg: "HS256", typ: "JWT" }),
  ).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const content = `${header}.${body}`;
  const signature = createHmac("sha256", tokenSecret)
    .update(content)
    .digest("base64url");

  return `${content}.${signature}`;
}

export function getToken(userId) {
  const now = Math.floor(Date.now() / 1000);
  return signToken({
    sub: String(userId),
    iat: now,
    exp: now + accessTokenLifetime,
  });
}

function verifyToken(token) {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const [header, body, signature] = parts;
  const content = `${header}.${body}`;
  const expectedSignature = createHmac("sha256", tokenSecret)
    .update(content)
    .digest();
  const receivedSignature = Buffer.from(signature, "base64url");

  if (
    receivedSignature.length !== expectedSignature.length ||
    !timingSafeEqual(receivedSignature, expectedSignature)
  ) {
    return null;
  }

  let payload;
  try {
    payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    return null;
  }

  if (
    typeof payload.sub !== "string" ||
    !Number.isInteger(payload.exp) ||
    payload.exp <= Math.floor(Date.now() / 1000)
  ) {
    return null;
  }

  return payload;
}

function refreshToken(token) {
  const payload = verifyToken(token);
  if (!payload) return null;
  return getToken(payload.sub);
}

export async function authMiddleware(c, next) {
  if (publicPaths.has(c.req.path)) return next();

  const authorization = c.req.header("Authorization") ?? "";
  const token = authorization.startsWith("Bearer ")
    ? authorization.slice(7)
    : null;
  const payload = verifyToken(token);

  if (!payload) {
    return c.json({ error: "Token invalid sau expirat." }, 401);
  }

  c.set("userId", payload.sub);
  if (payload.exp - Math.floor(Date.now() / 1000) <= 30) {
    const renewedToken = refreshToken(token);
    if (renewedToken) c.header("X-Access-Token", renewedToken);
  }

  await next();
}
