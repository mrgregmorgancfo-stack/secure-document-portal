export async function onRequestPost({request,env,data}) {
 const headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"};
 const reply=(body,status)=>Response.json(body,{status,headers});
 if(!data.adminEmail || request.headers.get("Origin")!=="https://docushield.it.com") return reply({error:"Forbidden"},403);
 const max=10*1024*1024;
 const length=Number(request.headers.get("Content-Length"));
 if(!Number.isSafeInteger(length)||length<1||length>max+65536) return reply({error:"Invalid request size"},413);
 if(!(request.headers.get("Content-Type")||"").startsWith("multipart/form-data;")) return reply({error:"Invalid content type"},415);
 let key,stored=false,committed=false;
 try {
  const admin=await env.DB.prepare("SELECT id FROM administrators WHERE lower(email)=lower(?) AND active=1").bind(data.adminEmail).first();
  if(!admin) return reply({error:"Administrator not provisioned"},403);
  const form=await request.formData();
  const file=form.get("file"),title=String(form.get("title")||"").trim();
  if(!(file instanceof File)||file.size<8||file.size>max||file.type!=="application/pdf"||!title||title.length>200) return reply({error:"A PDF up to 10 MiB and a title are required"},400);
  const bytes=await file.arrayBuffer();
  if(new TextDecoder().decode(bytes.slice(0,5))!=="%PDF-") return reply({error:"Invalid PDF signature"},415);
  const id=crypto.randomUUID();
  key="documents/"+id+".pdf";
  const filename=file.name.replace(/[\x00-\x1f\x7f/\\]/g,"_").slice(0,200)||"document.pdf";
  await env.DOCUMENTS.put(key,bytes,{httpMetadata:{contentType:"application/pdf",cacheControl:"no-store"}});
  stored=true;
  await env.DB.batch([
   env.DB.prepare("INSERT INTO documents (id,title,original_filename,storage_key,content_type,file_size,created_by) VALUES (?,?,?,?,?,?,?)").bind(id,title,filename,key,"application/pdf",file.size,admin.id),
   env.DB.prepare("INSERT INTO audit_logs (document_id,actor_id,action,outcome) VALUES (?,?,?,?)").bind(id,admin.id,"document_upload","success")
  ]);
  committed=true;
  return reply({id,title,fileSize:file.size},201);
 } catch {
  if(stored&&!committed) { try { await env.DOCUMENTS.delete(key); } catch {} }
  return reply({error:"Upload unavailable"},503);
 }
}
