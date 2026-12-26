// FAQAT SHU QATORGA Render manzilingizni yozing:
const RENDER_URL = 'https://gamehub-dvto.onrender.com/';

export default {
  fetch(request, env) {
    const u = new URL(request.url);
    if (!/^\/(api|share)\//.test(u.pathname)) return env.ASSETS.fetch(request);
    return fetch(new Request(RENDER_URL.replace(/\/$/, '') + u.pathname + u.search, request));
  }
};
