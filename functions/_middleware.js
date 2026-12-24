const deny = () => new Response("Administrator access denied", {status:403,headers:{"Cache-Control":"no-store"}});
const decode = s => Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/").padEnd(Math.ceil(s.length/4)*4,"=")), c=>c.charCodeAt(0));
const json = s => JSON.parse(new TextDecoder().decode(decode(s)));
export async function onRequest(context) {
  const {request,env} = context;
  const url = new URL(request.url);
  let path;
  try { path = decodeURIComponent(url.pathname).toLowerCase(); } catch { return deny(); }
  if (!/^\/(?:admin(?:\/|$|\.html$)|api\/admin(?:\/|$))/.test(path)) return context.next();
  try {
    if (url.hostname !== "docushield.it.com" || !env.ACCESS_AUD || !env.ADMIN_EMAIL) return deny();
    const issuer = "https://sparkling-frog-59b8.cloudflareaccess.com";
    const token = request.headers.get("Cf-Access-Jwt-Assertion");
    if (!token || token.length > 16384) return deny();
    const parts = token.split(".");
    if (parts.length !== 3) return deny();
    const header = json(parts[0]), claims = json(parts[1]);
    if (header.alg !== "RS256" || !header.kid) return deny();
    const res = await fetch(issuer+"/cdn-cgi/access/certs");
    if (!res.ok) return deny();
    const {keys} = await res.json();
    const jwk = keys.find(k=>k.kid===header.kid && k.kty==="RSA");
    if (!jwk) return deny();
    const key = await crypto.subtle.importKey("jwk",jwk,{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["verify"]);
    if (!await crypto.subtle.verify("RSASSA-PKCS1-v1_5",key,decode(parts[2]),new TextEncoder().encode(parts[0]+"."+parts[1]))) return deny();
    const now = Math.floor(Date.now()/1000);
    if (claims.iss!==issuer || !Array.isArray(claims.aud) || !claims.aud.includes(env.ACCESS_AUD) || typeof claims.exp!=="number" || claims.exp<=now || (claims.nbf && claims.nbf>now) || typeof claims.email!=="string" || claims.email.toLowerCase()!==env.ADMIN_EMAIL.toLowerCase()) return deny();
    context.data.adminEmail = claims.email;
    const response = await context.next();
    const secured = new Response(response.body,response);
    secured.headers.set("Cache-Control","no-store");
    return secured;
  } catch { return deny(); }
}
