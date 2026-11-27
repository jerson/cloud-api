import { createHash, randomBytes } from "node:crypto";
import { generators } from "openid-client";
import { BadRequestError } from "../errors";
const TTL = 5 * 60_000;
const digest = (value: string) => createHash("sha256").update(value).digest("hex");
interface Attempt {
  browser: string;
  verifier: string;
  nonce: string;
  returnTo: string;
  deviceId?: string;
  expires: number;
  previousSessionId?: string;
}
const attempts = new Map<string, Attempt>();
const byBrowser = new Map<string, string>();
function remove(key: string) {
  const row = attempts.get(key);
  if (row) byBrowser.delete(row.browser);
  attempts.delete(key);
}
export function beginGoogleAttempt(
  returnTo: string,
  deviceId?: string,
  previous?: unknown,
  previousSessionId?: string,
) {
  for (const [key, row] of attempts) if (row.expires <= Date.now()) remove(key);
  if (typeof previous === "string") {
    const key = byBrowser.get(digest(previous));
    if (key) remove(key);
  }
  if (attempts.size >= 1000)
    throw new BadRequestError("Too many pending sign-ins; try again shortly");
  const state = generators.state(),
    browser = randomBytes(32).toString("base64url"),
    verifier = generators.codeVerifier(),
    nonce = generators.nonce();
  const key = digest(state),
    proof = digest(browser);
  attempts.set(key, {
    browser: proof,
    verifier,
    nonce,
    deviceId,
    returnTo,
    expires: Date.now() + TTL,
    previousSessionId,
  });
  byBrowser.set(proof, key);
  return { state, browser, verifier, nonce };
}
export function consumeGoogleAttempt(state: unknown, browser: unknown) {
  if (
    typeof state !== "string" ||
    typeof browser !== "string" ||
    !/^[A-Za-z0-9_-]{43}$/.test(state) ||
    !/^[A-Za-z0-9_-]{43}$/.test(browser)
  )
    throw new BadRequestError("Invalid or expired Google sign-in");
  const key = digest(state),
    row = attempts.get(key);
  if (!row || row.expires <= Date.now() || row.browser !== digest(browser))
    throw new BadRequestError("Invalid or expired Google sign-in");
  remove(key);
  return row;
}
