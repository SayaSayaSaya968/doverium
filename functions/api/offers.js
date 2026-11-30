import {seed,correctedOffers} from '../../lib/catalog-seed.js';
export async function onRequestGet({env}) {
 try {
  const snapshot = env.CATALOG ? await env.CATALOG.get('published','json') : null;
  return Response.json(correctedOffers(snapshot?.offers || seed).filter(o=>!o.hidden),{headers:{'Cache-Control':'no-store'}});
 } catch {return new Response('Catalog unavailable',{status:503});}
}