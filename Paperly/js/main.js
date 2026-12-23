const CART_KEY = 'paperly-cart';
function readCart() {
  try { return JSON.parse(localStorage.getItem(CART_KEY) || '[]'); }
  catch { return []; }
}
function saveCart(cart) {
  localStorage.setItem(CART_KEY, JSON.stringify(cart));
}
document.addEventListener('click', (event) => {
  const addButton = event.target.closest('[data-add]');
  if (addButton) {
    const cart = readCart();
    const id = addButton.dataset.id;
    const existing = cart.find(item => item.id === id);
    if (existing) existing.quantity += 1;
    else cart.push({ id, name: addButton.dataset.name, price: Number(addButton.dataset.price), quantity: 1 });
    saveCart(cart);
    addButton.textContent = 'Добавлено ✓';
    setTimeout(() => addButton.textContent = 'В корзину', 1100);
  }
  const removeButton = event.target.closest('[data-remove]');
  if (removeButton) {
    saveCart(readCart().filter(item => item.id !== removeButton.dataset.remove));
    renderCart();
  }
});
function renderCart() {
  const root = document.querySelector('#cart-items');
  if (!root) return;
  const cart = readCart();
  const totalNode = document.querySelector('#cart-total');
  if (!cart.length) {
    root.innerHTML = '<div class="empty-state">Ваша корзина пока пуста. Загляните в каталог, чтобы выбрать что-нибудь красивое.</div>';
    totalNode.textContent = '0 ₽';
    return;
  }
  root.innerHTML = cart.map(item => `
    <div class="cart-row">
      <div><h3>${item.name}</h3><p>${item.quantity} шт. × ${item.price.toLocaleString('ru-RU')} ₽</p></div>
      <div><strong>${(item.quantity * item.price).toLocaleString('ru-RU')} ₽</strong>
      <button class="small-btn" data-remove="${item.id}" type="button">Удалить</button></div>
    </div>`).join('');
  const total = cart.reduce((sum, item) => sum + item.price * item.quantity, 0);
  totalNode.textContent = total.toLocaleString('ru-RU') + ' ₽';
}
document.addEventListener('DOMContentLoaded', renderCart);
const slides = document.querySelectorAll('.hero-slide');
const prevButton = document.querySelector('.slider-arrow.prev');
const nextButton = document.querySelector('.slider-arrow.next');

if (slides.length === 3) {
    let currentSlide = 1;
    let sliderInterval;

    function showSlide(index) {
        currentSlide = (index + slides.length) % slides.length;

        slides.forEach(slide => {
            slide.classList.remove('is-left', 'is-center', 'is-right');
        });

        slides[(currentSlide + 2) % 3].classList.add('is-left');
        slides[currentSlide].classList.add('is-center');
        slides[(currentSlide + 1) % 3].classList.add('is-right');
    }

    function startSlider() {
        clearInterval(sliderInterval);

        sliderInterval = setInterval(() => {
            showSlide(currentSlide + 1);
        }, 3500);
    }

    nextButton.addEventListener('click', () => {
        showSlide(currentSlide + 1);
        startSlider();
    });

    prevButton.addEventListener('click', () => {
        showSlide(currentSlide - 1);
        startSlider();
    });

    startSlider();
}