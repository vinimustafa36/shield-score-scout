import type { HttpEngine } from './http-engine.server';
import type { Profile } from './types';
import { isHtml, normalizeBody, similarity } from './false-positive.server';

const rnd = () => Math.random().toString(36).slice(2, 10);
export async function profileSite(http: HttpEngine, origin: string, entryUrl=origin+'/'): Promise<Profile> {
  const root = await http.request(entryUrl);
  if (!root.ok) return { root, misses: [], login: null, spa: false };
  const r = rnd();
  const [html, json, nested] = await Promise.all([http.request(`${origin}/sentinela-${r}`), http.request(`${origin}/sentinela-${r}.json`), http.request(`${origin}/api/sentinela-${r}/x`)]);
  const misses = [html, json, nested].filter(d => d.ok);
  let login = null;
  for (const path of ['/login', '/wp-login.php', '/signin', '/admin/login']) {
    if (!http.canAfford(1)) break;
    const d = await http.request(origin + path);
    if (d.ok && d.status === 200 && d.isLoginPage && similarity(d.body, root.body) < 0.9) { login = d; break; }
  }
  const spa = misses.some(m => m.status === 200 && isHtml(m) && similarity(m.body, root.body) > 0.85);
  void normalizeBody;
  return { root, misses, login, spa };
}
