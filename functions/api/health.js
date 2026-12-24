export async function onRequestGet({ env }) {
  try {
    if (!env.DB || !env.DOCUMENTS) throw new Error("Missing binding");
    await env.DB.prepare("SELECT 1").first();
    return Response.json({ service: "DocuShield", status: "ok" }, { headers: { "Cache-Control": "no-store" } });
  } catch {
    return Response.json({ service: "DocuShield", status: "unavailable" }, { status: 503, headers: { "Cache-Control": "no-store" } });
  }
}
