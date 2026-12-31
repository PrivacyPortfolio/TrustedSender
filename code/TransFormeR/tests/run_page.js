// Opens a page as a browser would, does what a person does, and prints what it sent. Reads one JSON object on stdin:
//   {html, url, script, set: {name: value}, submit: css, click: css or a list, answer: {status, body}}
// For a page that talks more than once: answers: [...] in place of answer, and device: {create, get} is what a passkey gives, as text, or null
// for a person who says no. asked is then what the page asked of the device.
const { JSDOM } = require('jsdom');
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
(async () => {
  const sent = [], asked = [], answers = input.answers && input.answers.slice();
  const plain = v => v instanceof dom.window.Uint8Array ? 'bytes:' + Buffer.from(v).toString('base64url')
    : Array.isArray(v) ? v.map(plain) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, plain(x)])) : v;
  const buffer = t => dom.window.Uint8Array.from(Buffer.from(t, 'base64url')).buffer;
  const dom = new JSDOM(input.html, {
    url: input.url, runScripts: 'dangerously', pretendToBeVisual: true,
    beforeParse(w) {
      w.HTMLElement.prototype.scrollIntoView = () => {};
      if (input.device) {
        w.PublicKeyCredential = function () {};
        const one = how => o => {
          asked.push(plain(o.publicKey));
          const c = input.device[how];
          if (!c) return Promise.reject(new w.Error('NotAllowedError'));
          return Promise.resolve({ id: c.id, rawId: buffer(c.rawId), type: c.type,
            response: Object.fromEntries(Object.entries(c.response).map(([k, v]) => [k, buffer(v)])) });
        };
        Object.defineProperty(w.navigator, 'credentials', { value: { create: one('create'), get: one('get') } });
      }
      w.fetch = (url, o) => {
        sent.push({ url, method: o.method, body: o.body, ...(answers && { headers: o.headers, credentials: o.credentials }) });
        const a = answers ? answers.shift() : input.answer;
        if (!a) return Promise.reject(new Error('no answer'));
        return Promise.resolve({ ok: a.status < 400, status: a.status, json: async () => JSON.parse(a.body) });
      };
    }
  });
  const d = dom.window.document;
  if (input.script) dom.window.eval(input.script);
  for (const [name, value] of Object.entries(input.set || {})) {
    const choice = d.querySelector(`input[type=radio][name="${name}"][value="${value}"]`);
    if (choice) choice.click(); else (d.querySelector(`[name="${name}"]`) || d.getElementById(name)).value = value;
  }
  if (input.submit) d.querySelector(input.submit).requestSubmit();
  for (const css of [].concat(input.click || [])) {
    d.querySelector(css).click();
    await new Promise(r => setTimeout(r, 30));
  }
  await new Promise(r => setTimeout(r, 30));
  const shown = [...d.querySelectorAll('main *')].filter(e => !e.children.length && !e.closest('[hidden]')).map(e => e.textContent.trim()).filter(Boolean);
  console.log(JSON.stringify({ sent, shown, address: dom.window.location.href, ...(input.device && { lines: [...d.querySelectorAll('main li')].map(e => e.textContent), asked, kept: { ...dom.window.localStorage, ...dom.window.sessionStorage } }) }));
})();
