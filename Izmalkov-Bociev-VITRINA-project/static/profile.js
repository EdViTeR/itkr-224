/* Progressive enhancement: all heart forms also work without JavaScript. */
(() => {
  const notice = document.getElementById('action-status');
  let timer;
  function announce(text, error = false) {
    if (!notice) return;
    clearTimeout(timer);
    notice.textContent = text;
    notice.classList.toggle('is-error', error);
    notice.hidden = false;
    timer = setTimeout(() => { notice.hidden = true; }, 5000);
  }
  document.addEventListener('submit', async event => {
    const form = event.target.closest('[data-favorite-form]');
    if (!form || !window.fetch) return;
    event.preventDefault();
    const button = form.querySelector('button');
    if (button.disabled) return;
    button.disabled = true;
    try {
      const response = await fetch(form.action, {
        method: 'POST', body: new FormData(form), credentials: 'same-origin',
        headers: { Accept: 'application/json' }
      });
      if (response.status === 401) {
        announce('Сессия завершена. Войдите в аккаунт заново.', true);
        return;
      }
      if (!response.ok || !(response.headers.get('Content-Type') || '').includes('application/json')) {
        throw new Error('Не удалось сохранить. Обновите страницу и попробуйте снова.');
      }
      const data = await response.json();
      button.classList.toggle('is-saved', data.saved);
      button.setAttribute('aria-pressed', String(data.saved));
      const label = data.saved ? 'Убрать из избранного' : 'Добавить в избранное';
      button.setAttribute('aria-label', `${label}: ${button.dataset.itemTitle}`);
      button.title = label;
      form.elements.saved.value = data.saved ? '0' : '1';
      document.querySelectorAll('[data-saved-count]').forEach(el => { el.textContent = data.saved_count; });
      announce(data.saved ? 'Добавлено в избранное' : 'Удалено из избранного');
      if (!data.saved && document.body.dataset.favoritesPage === 'true') {
        const section = form.closest('[data-saved-section]');
        form.closest('[data-card]').remove();
        if (section) {
          const remaining = section.querySelectorAll('[data-card]').length;
          section.querySelector('[data-section-count]').textContent = remaining;
          section.hidden = !remaining;
        }
        if (!document.querySelector('[data-saved-section]:not([hidden])')) {
          document.getElementById('favorites-empty').hidden = false;
        }
      }
    } catch (error) {
      announce(error.message || 'Не удалось сохранить. Попробуйте снова.', true);
    } finally { button.disabled = false; }
  });
})();
