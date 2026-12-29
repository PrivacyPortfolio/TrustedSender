// Shared submit handler. The page defines a global `form` and collectFormData(form).
// The status element is found by role, so a page can name its ids however it likes.
// A page sets its endpoint with data-endpoint on the form. An empty data-endpoint means "not
// deployed yet" and nothing is sent. A form with no data-endpoint attribute keeps using the
// legacy Apps Script URL below, which keeps the deployed forms working (see the notes in BACKLOG.md).
const ACTION_URL = form.hasAttribute('data-endpoint') ? form.dataset.endpoint : 'https://script.google.com/macros/s/AKfycbzqlfg2j19wA_uTGY7fngoDBsMs5oFNKFWvLdOblW-vYRFCfEaZxsYFG_4QmMoZDws/exec';
const status = form.querySelector('[role="status"]');

// fill any field marked data-prefill="query:xyz" from the URL
const query = new URLSearchParams(location.search);
form.querySelectorAll('[data-prefill]').forEach(function (field) {
  const value = query.get(field.dataset.prefill.split(':')[1]);
  if (value) {
    field.value = value;
    const wrapper = field.closest('.field');
    if (wrapper) wrapper.hidden = false;
  }
});

form.addEventListener('submit', function (event) {
  event.preventDefault();
  status.textContent = '';
  if (!ACTION_URL) { status.textContent = 'Not available yet. Please try again later.'; return; }
  fetch(ACTION_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'text/plain;charset=utf-8' },
    body: JSON.stringify(collectFormData(form))
  })
    .then(function (r) {
      if (r.status === 429) { status.textContent = 'Too many tries. Please try again later.'; return; }
      return r.json().then(function (j) { status.textContent = j.ok ? 'Submitted.' : 'Could not submit. Check your entry and try again.'; });
    })
    .catch(function () { status.textContent = 'Could not submit. Please try again.'; });
});
