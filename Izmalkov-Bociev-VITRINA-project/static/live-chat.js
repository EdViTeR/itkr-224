// Read new messages only while this conversation page is visible.
// This is polling (not push notifications): typical LAN refresh interval ≈ 2 seconds.
(() => {
  const history = document.querySelector('[data-live-chat]');
  if (!history) return;
  const csrf = document.querySelector('input[name="csrf_token"]')?.value;
  const endpoint = `/api/messages/thread/${encodeURIComponent(history.dataset.threadId)}/updates`;
  const status = document.querySelector('[data-chat-poll-status]');
  let afterId = Number(history.dataset.lastId) || 0;
  let inFlight = false;
  let stopped = false;
  function updateStatus(text) { if (status) status.textContent = text; }
  function appendMessage(message) {
    if (history.querySelector(`[data-message-id="${Number(message.id)}"]`)) return;
    history.querySelector('.chat-empty')?.remove();
    const nearBottom = (history.scrollHeight - history.scrollTop - history.clientHeight) < 120;
    const article = document.createElement('article');
    article.className = `chat-bubble${message.own ? ' own' : ''}`;
    article.dataset.messageId = String(message.id);
    const sender = document.createElement('strong');
    sender.textContent = message.own ? 'Вы' : message.sender_name;
    const text = document.createElement('p');
    text.textContent = message.body;
    const timestamp = document.createElement('time');
    timestamp.textContent = message.created_at;
    article.append(sender, text, timestamp);
    history.querySelector('#messages-end')?.before(article);
    if (nearBottom || message.own) history.scrollTop = history.scrollHeight;
  }
  async function refresh() {
    if (stopped || document.hidden || inFlight) return;
    inFlight = true;
    try {
      const params = new URLSearchParams({csrf_token: csrf || '', after_id: String(afterId)});
      const response = await fetch(endpoint, {method: 'POST', credentials: 'same-origin',
        cache: 'no-store', headers: {'Accept': 'application/json', 'Content-Type': 'application/x-www-form-urlencoded'},
        body: params.toString()});
      if (response.status === 401 || response.status === 403) {
        stopped = true;
        updateStatus('Сессия истекла. Перезагрузите страницу и войдите снова.');
        return;
      }
      if (!response.ok) throw new Error('network');
      const data = await response.json();
      for (const message of data.messages || []) {
        appendMessage(message);
        afterId = Math.max(afterId, Number(message.id) || 0);
      }
      updateStatus('Сообщения проверяются примерно каждые 2 секунды. Вкладка активна.');
    } catch (error) {
      updateStatus('Связь с сервером временно недоступна — повторим запрос.');
    } finally { inFlight = false; }
  }
  refresh();
  const timer = window.setInterval(refresh, 2000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
  window.addEventListener('pagehide', () => { stopped = true; window.clearInterval(timer); }, {once: true});
})();
