// Require HTTP Basic Auth for all Pages Function routes.
// Credentials are configured as encrypted Cloudflare secrets.
export async function onRequest(context) {
  const { request, env } = context;
  const isAdmin = /^\/admin(?:\/|$|\.html$)/i.test(new URL(request.url).pathname);
  const user = isAdmin ? env.ADMIN_AUTH_USER : env.BASIC_AUTH_USER;
  const password = isAdmin ? env.ADMIN_AUTH_PASSWORD : env.BASIC_AUTH_PASSWORD;
  const headers = {
    "Cache-Control": "private, no-store, max-age=0",
    "X-Robots-Tag": "noindex, nofollow, noarchive",
    "WWW-Authenticate": 'Basic realm="'+(isAdmin?'Doverium Admin':'Doverium')+'", charset="UTF-8"'
  };
  const reject = () => new Response("Authentication required", { status: 401, headers });
  if (!user || !password) return reject();
  const auth = request.headers.get("Authorization") || "";
  const match = /^Basic\s+([^\s]+)$/i.exec(auth);
  if (!match) return reject();
  let supplied;
  try {
    supplied = new TextDecoder("utf-8", {fatal:true}).decode(Uint8Array.from(atob(match[1]), c => c.charCodeAt(0)));
  } catch { return reject(); }
  const enc = new TextEncoder();
  const hash = async s => new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)));
  const [a,b] = await Promise.all([hash(supplied),hash(user + ":" + password)]);
  let diff = 0;
  for(let i=0;i<a.length;i++) diff |= a[i]^b[i];
  if(diff !== 0) return reject();
  const response = await context.next();
  const out = new Response(response.body, response);
  out.headers.set("Cache-Control", "private, no-store, max-age=0");
  out.headers.set("X-Robots-Tag", "noindex, nofollow, noarchive");
  return out;
}
