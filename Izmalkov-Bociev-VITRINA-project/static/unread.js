// Poll only while a signed-in page is visible. The server scopes counts to the current session.
(() => {
  const badges = document.querySelectorAll('[data-unread-badge]');
  if (!badges.length) return;
  let inFlight = false;
  async function refresh() {
    if (document.hidden || inFlight) return;
    inFlight = true;
    try {
      const response = await fetch('/api/messages/unread', {
        credentials: 'same-origin', cache: 'no-store',
        headers: { 'Accept': 'application/json' }
      });
      if (!response.ok) return;
      const data = await response.json();
      const count = Math.max(0, Number(data.unread) || 0);
      badges.forEach(el => { el.textContent = count ? String(count) : ''; el.hidden = !count; });
    } catch (_) { /* Network interruptions are not fatal. */ }
    finally { inFlight = false; }
  }
  refresh();
  const interval = window.setInterval(refresh, 3000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
  window.addEventListener('pagehide', () => window.clearInterval(interval), { once: true });
})();
