/* Synchronous pre-paint boot script (CSP script-src 'self' compliant).
 * Prevents dark-mode flash and Create->Unlock vertical jump on mobile open. */
(function () {
  try {
    var root = document.documentElement;
    var theme = localStorage.getItem('bark_theme');
    if (theme === 'dark' || theme === 'light') {
      root.setAttribute('data-theme', theme);
    }
    if (localStorage.getItem('keel_has_vault') === '1') {
      root.setAttribute('data-vault-hint', 'unlock');
    }
  } catch (_) {
    // Ignore storage restrictions
  }
})();
