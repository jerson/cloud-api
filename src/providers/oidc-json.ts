export function isJSONObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

export async function fetchOIDCJSON(
  endpoint: string,
  headers: Record<string, string>,
  contentTypes: string[],
) {
  const response = await fetch(endpoint, {
    headers,
    redirect: "error",
    signal: AbortSignal.timeout(8000),
  });
  const type = response.headers
    .get("content-type")
    ?.split(";", 1)[0]
    .trim()
    .toLowerCase();
  if (!response.ok || !response.body || !type || !contentTypes.includes(type)) {
    await response.body?.cancel();
    throw new Error("Invalid OIDC JSON response");
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 128 * 1024) throw new Error("OIDC JSON response exceeds limit");
      chunks.push(value);
    }
  } finally {
    await reader.cancel();
    reader.releaseLock();
  }
  const json: unknown = JSON.parse(Buffer.concat(chunks, size).toString("utf8"));
  if (!isJSONObject(json)) throw new Error("Invalid OIDC JSON object");
  return json;
}
