// Opens a page as a browser would, does what a person does, and prints what it sent. Reads one JSON object on stdin:
//   {html, url, script, set: {name: value}, submit: css, click: css, answer: {status, body}}
const { JSDOM } = require('jsdom');
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
(async () => {
  const sent = [];
  const dom = new JSDOM(input.html, {
    url: input.url, runScripts: 'dangerously', pretendToBeVisual: true,
    beforeParse(w) {
      w.HTMLElement.prototype.scrollIntoView = () => {};
      w.fetch = (url, o) => {
        sent.push({ url, method: o.method, body: o.body });
        const a = input.answer;
        return Promise.resolve({ ok: a.status < 400, status: a.status, json: () => Promise.resolve(JSON.parse(a.body)) });
      };
    }
  });
  const d = dom.window.document;
  if (input.script) dom.window.eval(input.script);
  for (const [name, value] of Object.entries(input.set || {})) {
    const choice = d.querySelector(`input[type=radio][name="${name}"][value="${value}"]`);
    if (choice) choice.click(); else d.querySelector(`[name="${name}"]`).value = value;
  }
  if (input.submit) d.querySelector(input.submit).requestSubmit();
  if (input.click) d.querySelector(input.click).click();
  await new Promise(r => setTimeout(r, 30));
  const shown = [...d.querySelectorAll('main *')].filter(e => !e.children.length && !e.closest('[hidden]')).map(e => e.textContent.trim()).filter(Boolean);
  console.log(JSON.stringify({ sent, shown, address: dom.window.location.href }));
})();
