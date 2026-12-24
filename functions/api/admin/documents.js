export async function onRequestGet({request,env,data}) {
  const headers = {"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"};
  if (!data.adminEmail) return Response.json({error:"Forbidden"},{status:403,headers});
  const url = new URL(request.url);
  const offset = Number(url.searchParams.get("offset") || "0");
  if (!Number.isSafeInteger(offset) || offset < 0 || offset > 1000000) return Response.json({error:"Invalid offset"},{status:400,headers});
  try {
    const {results} = await env.DB.prepare("SELECT id,title,original_filename,content_type,file_size,created_at FROM documents ORDER BY created_at DESC,id DESC LIMIT 51 OFFSET ?").bind(offset).all();
    return Response.json({documents:results.slice(0,50),nextOffset:results.length>50?offset+50:null},{headers});
  } catch {
    return Response.json({error:"Document inventory unavailable"},{status:503,headers});
  }
}
