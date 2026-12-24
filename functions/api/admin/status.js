export async function onRequestGet({env,data}) {
  if (!data.adminEmail) return new Response("Forbidden",{status:403});
  try {
    await env.DB.prepare("SELECT 1").first();
    return Response.json({authenticated:true,database:"connected",storage:env.DOCUMENTS?"configured":"missing"},{headers:{"Cache-Control":"no-store"}});
  } catch {
    return Response.json({authenticated:true,database:"unavailable"},{status:503});
  }
}
