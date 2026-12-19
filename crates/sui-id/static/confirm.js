// sui-id confirmation-dialog helper (RFC 155 F23).
//
// Delegated `submit` handler for any <form data-confirm="MESSAGE">.
// Shows a native confirm() with MESSAGE and cancels the submit if the
// user declines.
//
// Loaded via `<script src="/static/confirm.js" defer></script>`.
// Previously each confirming form carried its own inline
// `onsubmit="return confirm('...')"` attribute; externalised because
// the `Content-Security-Policy: script-src 'self'` rule blocks every
// inline event-handler attribute, not only inline `<script>` blocks
// -- so those handlers never ran, and the forms submitted unconfirmed.

(function () {
  document.addEventListener('submit', function (e) {
    var message = e.target.getAttribute('data-confirm');
    if (message !== null && !window.confirm(message)) {
      e.preventDefault();
    }
  });
})();
