// Refresh the conversation list without a full page reload (one shared server/database).
(() => {
  const list = document.querySelector('[data-live-inbox]');
  if (!list) return;
  const empty = document.querySelector('[data-inbox-empty]');
  let running = false;
  let disposed = false;
  let previousState = "";
  function label(tag, value) {const node = document.createElement(tag); node.textContent = value; return node;}
  function makeThread(item) {
    const entry = document.createElement('a');
    entry.className = 'message-thread';
    const headline = document.createElement('div');
    headline.append(label('strong', item.partner), label('span', item.suit_title));
    if (Number(item.unread_messages) > 0) {
      const badge = label('span', String(item.unread_messages));
      badge.className = 'message-unread-badge'; headline.append(badge);
    }
    entry.append(headline, label('p', item.last_message), label('small', item.last_activity || ''));
    entry.href = item.href;
    return entry;
  }
  async function refresh() {
    if (disposed || document.hidden || running) return;
    running = true;
    try {
      const resp = await fetch('/api/messages/threads', {credentials: 'same-origin',
        cache: 'no-store', headers: {Accept: 'application/json'}});
      if (!resp.ok) return;
      const data = await resp.json();
      const rows = Array.isArray(data.threads) ? data.threads : [];
      const currentState = JSON.stringify(rows);
      if (currentState === previousState) return;
      previousState = currentState;
      const fragment = document.createDocumentFragment();
      rows.forEach(thread => fragment.append(makeThread(thread)));
      list.replaceChildren(fragment);
      if (empty) empty.hidden = rows.length > 0;
    } catch (_) { /* Keep last visible state while offline. */ }
    finally { running = false; }
  }
  refresh();
  const timer = window.setInterval(refresh, 3000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
  window.addEventListener('pagehide', () => { disposed = true; window.clearInterval(timer); }, {once:true});
})();
