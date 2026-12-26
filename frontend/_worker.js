// Cloudflare Pages: /api va /share so'rovlari Render serveriga uzatiladi.
export default {
  fetch(request, env) {
    const u = new URL(request.url);
    if (!/^\/(api|share)\//.test(u.pathname)) return env.ASSETS.fetch(request);
    return fetch(new Request(env.BACKEND_URL.replace(/\/$/, '') + u.pathname + u.search, request));
  }
};
