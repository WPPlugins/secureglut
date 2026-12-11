/* SecureGlut admin: confirm dialogs for destructive buttons. */
document.addEventListener('submit', function (e) {
  var msg = e.target && e.target.getAttribute && e.target.getAttribute('data-confirm');
  if (msg && !window.confirm(msg)) {
    e.preventDefault();
  }
});

/* Slide-out menu */
(function () {
  var app = document.getElementById('secureglut-app');
  if (!app) { return; }
  var btn = app.querySelector('.sg-hamburger');
  var drawer = app.querySelector('.sg-drawer');
  function set(open) {
    app.classList.toggle('sg-drawer-open', open);
    document.body.classList.toggle('sg-lock', open);
    if (btn) { btn.setAttribute('aria-expanded', open ? 'true' : 'false'); }
    if (drawer) { drawer.setAttribute('aria-hidden', open ? 'false' : 'true'); }
  }
  app.addEventListener('click', function (e) {
    var t = e.target.closest ? e.target.closest('[data-sg-drawer]') : null;
    if (t) { set('open' === t.getAttribute('data-sg-drawer')); }
  });
  document.addEventListener('keydown', function (e) { if ('Escape' === e.key) { set(false); } });
})();
