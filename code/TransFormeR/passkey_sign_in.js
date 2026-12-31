// Signing in to a TrustedSender API with a passkey. It touches nothing on the page, so any screen can use it, and none has to:
//
//   const api = TrustedSenderSignIn('https://api.host.example');
//   if (api.supported()) await api.setUp(ticket);     // once: the ticket comes from confirming the registered address
//   await api.askForLink(url, 'ann@shop.example');    // lost the device: the link that arrives carries a new ticket, for setUp again
//   await api.signIn();                               // the device asks for a fingerprint, a face or a PIN
//   const mine = await api.call('GET', '/trusted-sender/addresses');
//
// The access token stays in here, for its ten minutes, and is never written down or given to the page. An agent needs none of this: it has
// a key of its own and calls /oauth/token. What goes wrong is an Error with a code: unsupported | cancelled | refused | signed_out |
// unreachable | too_many | whatever the API says, with its status.
(function (root) {
  'use strict';
  function toBytes(text) {
    const plain = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
    return Uint8Array.from(plain, function (c) { return c.charCodeAt(0); });
  }
  function toText(buffer) {
    let plain = '';
    new Uint8Array(buffer).forEach(function (b) { plain += String.fromCharCode(b); });
    return btoa(plain).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function problem(code, status) {
    const e = new Error(code);
    e.code = code;
    if (status) e.status = status;
    return e;
  }

  root.TrustedSenderSignIn = function (base) {
    base = base.replace(/\/+$/, '');
    let token = null, ends = 0;

    async function send(method, path, body, headers, elsewhere) {
      let r, answer = null;
      try {
        r = await root.fetch(elsewhere || base + path, {
          method: method, credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer',
          headers: Object.assign(body === undefined ? {} : { 'Content-Type': 'application/json' }, headers),
          body: body === undefined ? undefined : JSON.stringify(body)
        });
      } catch (e) { throw problem('unreachable'); }
      try { answer = await r.json(); } catch (e) { /* no body */ }
      if (r.ok) return answer;
      throw problem(r.status === 429 ? 'too_many' : answer && (answer.code || (answer.error === 'sign_in_failed' ? 'refused' : answer.error)) || 'refused', r.status);
    }

    // the device's part. Nothing else here knows what a passkey is
    async function ask(how, options) {
      let made;
      try {
        made = await root.navigator.credentials[how]({ publicKey: options });
      } catch (e) { throw problem('cancelled'); }           // the person said no, or waited too long: the browser does not say which
      if (!made) throw problem('cancelled');
      const response = {};
      ['clientDataJSON', 'attestationObject', 'authenticatorData', 'signature', 'userHandle'].forEach(function (name) {
        if (made.response[name]) response[name] = toText(made.response[name]);
      });
      return { id: made.id, rawId: toText(made.rawId), type: made.type, response: response, clientExtensionResults: {} };
    }

    const api = {
      supported: function () { return !!(root.PublicKeyCredential && root.navigator.credentials); },

      setUp: async function (ticket) {
        if (!api.supported()) throw problem('unsupported');
        const options = await send('POST', '/sign-in/setup/start', { ticket: ticket });
        options.challenge = toBytes(options.challenge);
        options.user.id = toBytes(options.user.id);
        delete options.excludeCredentials;
        await send('POST', '/sign-in/setup/finish', { ticket: ticket, credential: await ask('create', options) });
      },

      signIn: async function () {
        if (!api.supported()) throw problem('unsupported');
        const options = await send('POST', '/sign-in/start', {});
        options.challenge = toBytes(options.challenge);
        delete options.allowCredentials;                     // the device knows which passkey is for this site
        const answer = await send('POST', '/sign-in/finish', { credential: await ask('get', options) });
        token = answer.access_token;
        ends = Date.now() + answer.expires_in * 1000;
      },

      // url: the registration side's /registrations/sign-in-link. The answer is the same whether or not the address is known
      askForLink: async function (url, email) { await send('POST', '', { email: email }, {}, url); },

      signedIn: function () { return token !== null && Date.now() < ends; },
      signOut: function () { token = null; },

      // any endpoint of the API. The sign-in decides whose data comes back
      call: async function (method, path, body, headers) {
        if (!api.signedIn()) { token = null; throw problem('signed_out'); }
        try {
          return await send(method, path, body, Object.assign({}, headers, { Authorization: 'Bearer ' + token }));
        } catch (e) {
          if (e.status === 401) { token = null; throw problem('signed_out', 401); }
          throw e;
        }
      }
    };
    return api;
  };
}(typeof window === 'undefined' ? globalThis : window));
