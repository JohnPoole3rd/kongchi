/* Verification harness — console lane, V2-02/V2-19/V2-20 (run_3f4c899b).
 *
 * Runs web/sw.js in a vm sandbox with mocked ServiceWorker globals and
 * exercises the security-relevant behaviour:
 *   - all five listeners register (install/activate/fetch/push/notificationclick)
 *   - activate prunes foreign caches, keeps the versioned CACHE
 *   - install pre-caches app-shell assets with content-type validation
 *   - fetch: /api/* never cached; assets cached only on expected
 *     content-type; network failure falls back to cache / 503
 *   - push: payload url sanitisation (foreign origin / protocol-relative /
 *     javascript: -> "/"; root-relative and same-origin kept), title/body caps,
 *     raw-text fallback when json() throws
 *   - notificationclick: url re-validated before navigate/openWindow
 *
 * Mock fidelity notes:
 *   - PushMessageData.json() is SYNCHRONOUS per the Push API spec (throws
 *     SyntaxError on invalid JSON); text() likewise.
 *   - sw.js uses bare globals `clients`, `caches`, `fetch` (ServiceWorker
 *     GlobalScope), so the sandbox provides them at top level.
 *   - Response/Headers are minimal mocks (avoids undici WASM under seccomp).
 *
 * Usage: node verification/sw-functional-test.js   (needs node >= 18; no deps)
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const SW_PATH = path.join(__dirname, '..', '..', '..', '..', '..', 'crates', 'kongchi', 'src', 'commands', 'daemon', 'web', 'sw.js');
const src = fs.readFileSync(SW_PATH, 'utf8');

let failures = 0;
function check(name, ok, detail) {
  if (ok) {
    console.log(`PASS ${name}`);
  } else {
    failures += 1;
    console.log(`FAIL ${name}${detail ? ` — ${detail}` : ''}`);
  }
}
function eq(name, actual, expected) {
  check(name, actual === expected, `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}

const listeners = {};
const cachePuts = [];
const cacheDeletes = [];
const openedCaches = [];
const notifications = [];
let fetchHandler = null;

/* Minimal Response/Headers mocks — avoids pulling undici's WASM HTTP stack
 * into the sandbox. Only the surface sw.js touches: status, type,
 * headers.get('content-type'), clone(). */
class MockHeaders {
  constructor(headers) {
    this._h = {};
    for (const [k, v] of Object.entries(headers || {})) this._h[k.toLowerCase()] = String(v);
  }
  get(name) {
    const value = this._h[String(name).toLowerCase()];
    return value === undefined ? null : value;
  }
}
class MockResponse {
  constructor(body, init = {}) {
    this.body = body;
    this.status = init.status !== undefined ? init.status : 200;
    this.type = 'basic';
    this.headers = new MockHeaders(init.headers || {});
  }
  clone() {
    const copy = new MockResponse(this.body, { status: this.status });
    copy.headers = this.headers;
    return copy;
  }
}

const clientsMock = {
  claim: () => Promise.resolve(),
  matchAll: () => Promise.resolve([]),
  openWindow: (url) => {
    notifications.push(['openWindow', url]);
    return Promise.resolve();
  },
};

const sandbox = {
  console,
  URL,
  Response: MockResponse,
  Promise,
  caches: {
    open: (name) => {
      openedCaches.push(name);
      return Promise.resolve({
        put: (key, response) => {
          const keyText = typeof key === 'string' ? key : (key && key.url) || String(key);
          cachePuts.push(keyText);
          return Promise.resolve();
        },
      });
    },
    keys: () => Promise.resolve(['kongchi-console-v2', 'kongchi-console-v1', 'stale-cache']),
    delete: (name) => {
      cacheDeletes.push(name);
      return Promise.resolve();
    },
    match: () => Promise.resolve(undefined),
  },
  clients: clientsMock,
  fetch: (req) => (fetchHandler ? fetchHandler(req) : Promise.reject(new Error('offline'))),
};
sandbox.self = {
  addEventListener: (name, fn) => { listeners[name] = fn; },
  location: { origin: 'http://localhost:8787' },
  skipWaiting: () => Promise.resolve(),
  clients: clientsMock,
  registration: {
    showNotification: (title, opts) => {
      notifications.push([title, opts]);
      return Promise.resolve();
    },
  },
};

vm.createContext(sandbox);
vm.runInContext(src, sandbox, { filename: 'sw.js' });

/* 1. listener registration (V2-02/V2-19/V2-20 surface) */
for (const name of ['install', 'activate', 'fetch', 'push', 'notificationclick']) {
  check(`listener registered: ${name}`, typeof listeners[name] === 'function');
}

/* 2. install pre-caches app shell with content-type validation (V2-19) */
fetchHandler = (req) => {
  const input = typeof req === 'string' ? req : req.url;
  const url = new URL(input, 'http://localhost:8787');
  const type = /\.js$/i.test(url.pathname) ? 'application/javascript'
    : /\.css$/i.test(url.pathname) ? 'text/css'
    : /\.svg$/i.test(url.pathname) ? 'image/svg+xml'
    : /\.png$/i.test(url.pathname) ? 'image/png'
    : /\.webmanifest$/i.test(url.pathname) ? 'application/manifest+json'
    : 'text/html';
  return Promise.resolve(new MockResponse('x', { status: 200, headers: { 'content-type': type } }));
};
cachePuts.length = 0;
listeners.install({ waitUntil: (p) => p });
setTimeout(() => {
  const shellCached = [
    '/manifest.webmanifest', '/assets/app.css', '/assets/app.js', '/assets/logo.svg',
    '/icons/icon-192.png', '/icons/icon-512.png', '/icons/icon-512-maskable.png',
    '/icons/apple-touch-icon.png',
  ];
  const rootCached = cachePuts.includes('/');
  check('install precaches app shell (root + 8 assets)', rootCached && shellCached.every((a) => cachePuts.includes(a)),
    `cached: ${JSON.stringify(cachePuts)}`);
  check('install used the versioned cache name', openedCaches.includes('kongchi-console-v2'),
    `opened: ${JSON.stringify(openedCaches)}`);

  /* 3. install rejects mismatched content-type (V2-19) */
  cachePuts.length = 0;
  openedCaches.length = 0;
  fetchHandler = () => Promise.resolve(new MockResponse('<html>', { status: 200, headers: { 'content-type': 'text/html' } }));
  listeners.install({ waitUntil: (p) => p });
  setTimeout(() => {
    const jsCached = cachePuts.some((k) => /app\.js$/.test(k));
    const cssCached = cachePuts.some((k) => /app\.css$/.test(k));
    check('install skips bodies whose content-type does not match the asset', !jsCached && !cssCached,
      `cached: ${JSON.stringify(cachePuts)}`);

    /* 4. fetch behaviour (V2-02 network-first, V2-19 integrity, offline fallback) */
    cachePuts.length = 0;
    let respondWithResult = null;
    const makeEvent = (url, mode) => ({
      request: { method: 'GET', url, mode },
      respondWith: (p) => { respondWithResult = p; },
      waitUntil: () => {},
    });

    fetchHandler = () => Promise.resolve(new MockResponse('body', {
      status: 200,
      headers: { 'content-type': 'application/javascript' },
    }));
    listeners.fetch(makeEvent('http://localhost:8787/assets/app.js', 'default'));
    respondWithResult.then(() => {
      check('asset fetch caches same-origin 200 with expected content-type',
        cachePuts.some((k) => /app\.js$/.test(k)), `cached: ${JSON.stringify(cachePuts)}`);

      cachePuts.length = 0;
      fetchHandler = () => Promise.resolve(new MockResponse('data', {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }));
      listeners.fetch(makeEvent('http://localhost:8787/api/v1/runs', 'default'));
      respondWithResult.then(() => {
        check('api fetch is never cached', cachePuts.length === 0, `cached: ${JSON.stringify(cachePuts)}`);

        cachePuts.length = 0;
        fetchHandler = () => Promise.reject(new Error('offline'));
        listeners.fetch(makeEvent('http://localhost:8787/', 'navigate'));
        respondWithResult.then((response) => {
          check('offline navigation resolves to a Response (mock cache miss -> 503)',
            response && response.status === 503, `status=${response && response.status}`);

          /* 5. push payload url sanitisation + text caps (V2-20).
             PushMessageData.json()/text() are synchronous per spec. */
          const pushCases = [
            ['https://evil.example/login', '/'],
            ['//evil.example/x', '/'],
            ['javascript:alert(1)', '/'],
            ['data:text/html,<script>alert(1)</script>', '/'],
            ['/tasks/tsk_1', '/tasks/tsk_1'],
            ['/\\evil.com/x', '/'],
            ['\\evil.com', '/'],
            ['/', '/'],
            ['http://localhost:8787/run/run_1?x=1#y', '/run/run_1?x=1#y'],
            ['task/detail', '/task/detail'],
          ];
          let chain = Promise.resolve();
          for (const [input, expected] of pushCases) {
            chain = chain.then(() => {
              notifications.length = 0;
              listeners.push({
                data: {
                  json: () => ({ title: 'Task update', body: 'b', url: input }),
                  text: () => 'raw',
                },
                waitUntil: (p) => p,
              });
              const note = notifications.find((n) => Array.isArray(n) && n[1] && n[1].data);
              eq(`push url ${JSON.stringify(input)} -> ${JSON.stringify(expected)}`,
                note ? note[1].data.url : '(none)', expected);
              eq(`push title taken from payload for ${JSON.stringify(input)}`,
                note ? note[0] : '(none)', 'Task update');
            });
          }
          chain.then(() => {
            notifications.length = 0;
            const longTitle = 'T'.repeat(200);
            const longBody = 'B'.repeat(500);
            listeners.push({
              data: {
                json: () => ({ title: longTitle, body: longBody, url: '/x' }),
                text: () => 'raw',
              },
              waitUntil: (p) => p,
            });
            const note = notifications.find((n) => Array.isArray(n) && n[1] && n[1].data);
            check('push title capped at 120 chars', note && note[0] && note[0].length === 120,
              note ? `len=${note[0].length}` : '(none)');
            check('push body capped at 400 chars', note && note[1].body.length === 400,
              note ? `len=${note[1].body.length}` : '(none)');

            /* raw-text fallback: json() throws -> body = text(), url "/" */
            notifications.length = 0;
            listeners.push({
              data: {
                json: () => { throw new SyntaxError('not json'); },
                text: () => 'plain text alert',
              },
              waitUntil: (p) => p,
            });
            const textNote = notifications.find((n) => Array.isArray(n) && n[1] && n[1].data);
            eq('push raw-text fallback uses default title', textNote ? textNote[0] : '(none)', 'Kongchi Console');
            eq('push raw-text fallback uses text() as body', textNote ? textNote[1].body : '(none)', 'plain text alert');
            eq('push raw-text fallback url is "/"', textNote ? textNote[1].data.url : '(none)', '/');

            /* 6. notificationclick re-validates the url (V2-20).
               openWindow happens inside a promise .then — defer asserts. */
            notifications.length = 0;
            listeners.notificationclick({
              notification: { close: () => {}, data: { url: 'https://evil.example/phish' } },
              waitUntil: (p) => p,
            });
            setTimeout(() => {
              const opened = notifications.find((n) => n[0] === 'openWindow');
              eq('notificationclick openWindow uses sanitized url', opened ? opened[1] : '(none)', '/');

              /* 7. activate prunes foreign caches (V2-02) */
              cacheDeletes.length = 0;
              listeners.activate({ waitUntil: (p) => p });
              setTimeout(() => {
                check('activate deletes foreign caches, keeps kongchi-console-v2',
                  cacheDeletes.includes('kongchi-console-v1')
                  && cacheDeletes.includes('stale-cache')
                  && !cacheDeletes.includes('kongchi-console-v2'),
                  `deleted: ${JSON.stringify(cacheDeletes)}`);

                console.log(failures === 0 ? '\nSW_FUNC_TEST: ALL PASS' : `\nSW_FUNC_TEST: ${failures} FAILURE(S)`);
                process.exit(failures === 0 ? 0 : 1);
              }, 10);
            }, 10);
          }).catch((err) => {
            console.log(`FAIL harness chain error — ${err && err.stack ? err.stack : err}`);
            process.exit(1);
          });
        });
      });
    });
  }, 50);
}, 50);