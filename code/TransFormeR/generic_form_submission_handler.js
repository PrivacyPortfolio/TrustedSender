const ACTION_URL = 'https://script.google.com/macros/s/AKfycbzqlfg2j19wA_uTGY7fngoDBsMs5oFNKFWvLdOblW-vYRFCfEaZxsYFG_4QmMoZDws/exec';
const status = document.getElementById('yoai-status');

// fill any field marked data-prefill="query:xyz" from the URL
const query = new URLSearchParams(location.search);
form.querySelectorAll('[data-prefill]').forEach(function (field) {
  const value = query.get(field.dataset.prefill.split(':')[1]);
  if (value) { field.value = value; field.closest('.field').hidden = false; }
});

form.addEventListener('submit', function (event) {
  event.preventDefault();
  status.textContent = '';
  fetch(ACTION_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'text/plain;charset=utf-8' },
    body: JSON.stringify(collectFormData(form))
  })
    .then(function (r) { return r.json(); })
    .then(function (j) { status.textContent = j.ok ? 'Submitted.' : 'Could not submit. Check your entry and try again.'; })
    .catch(function () { status.textContent = 'Could not submit. Please try again.'; });
});
