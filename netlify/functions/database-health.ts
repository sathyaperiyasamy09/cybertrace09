import { db } from "../../db/index.js";
import { meta } from "../../db/schema.js";

export const config = { path: "/api/db/health" };

export default async function (request: Request) {
  if (request.method !== "GET") {
    return new Response(null, { status: 405, headers: { Allow: "GET" } });
  }

  const headers = { "Cache-Control": "no-store" };

  try {
    await db.select({ key: meta.key }).from(meta).limit(1);
    return Response.json({ status: "ok" }, { headers });
  } catch {
    return Response.json({ status: "unavailable" }, { status: 503, headers });
  }
}
