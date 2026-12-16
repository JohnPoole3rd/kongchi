/* Verification harness — console lane, V2-21/V2-50/V2-51 (run_3f4c899b).
 *
 * Extracts the client-side guard block from web/app.js (COLOR_RE,
 * CLASS_TOKEN_RE, safeColor, safeClassToken, isDataImageUrl) and unit-tests
 * it against hostile inputs: CSS injection via color, class/markup injection,
 * and non-data attachment URIs. Also asserts the h() attribute contract
 * comment documents the innerHTML sink (PWA-6).
 *
 * Usage: node verification/app-guards-test.js   (needs node >= 18; no deps)
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const APP_PATH = path.join(__dirname, '..', '..', '..', '..', '..', 'crates', 'kongchi', 'src', 'commands', 'daemon', 'web', 'app.js');
const src = fs.readFileSync(APP_PATH, 'utf8');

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

/* Extract the guard block: from "const COLOR_RE" to "async function api(". */
const start = src.indexOf('const COLOR_RE');
const end = src.indexOf('async function api(');
if (start === -1 || end === -1 || end <= start) {
  console.log('FAIL guard block not found in app.js (COLOR_RE ... api)');
  process.exit(1);
}
const block = src.slice(start, end);

const ctx = { module: { exports: {} } };
vm.createContext(ctx);
vm.runInContext(`${block}\nmodule.exports = { safeColor, safeClassToken, isDataImageUrl };`, ctx);
const { safeColor, safeClassToken, isDataImageUrl } = ctx.module.exports;

/* safeColor (V2-21): only #rrggbb passes; anything else falls back. */
eq('safeColor accepts 6-digit hex', safeColor('#abc123', '#000000'), '#abc123');
eq('safeColor accepts uppercase hex', safeColor('#ABCDEF', '#000000'), '#ABCDEF');
eq('safeColor rejects CSS injection', safeColor('red; background-image: url(https://evil.example/x)', '#000000'), '#000000');
eq('safeColor rejects 3-digit hex (server contract is #rrggbb)', safeColor('#fff', '#000000'), '#000000');
eq('safeColor rejects empty', safeColor('', '#000000'), '#000000');
eq('safeColor rejects null', safeColor(null, '#000000'), '#000000');
eq('safeColor trims surrounding whitespace', safeColor('  #123456  ', '#000000'), '#123456');

/* safeClassToken (V2-21): allowlist charset for enum-like class tokens. */
eq('safeClassToken accepts plain token', safeClassToken('reviewing', 'info'), 'reviewing');
eq('safeClassToken lowercases', safeClassToken('Changes_Requested', 'info'), 'changes_requested');
eq('safeClassToken accepts multiword labels', safeClassToken('0 unread', 'info'), '0 unread');
eq('safeClassToken rejects quotes/markup', safeClassToken('bad" onmouseover="alert(1)', 'info'), 'info');
eq('safeClassToken rejects braces/semicolons (CSS syntax)', safeClassToken('x; color:red; }', 'info'), 'info');
eq('safeClassToken rejects angle brackets', safeClassToken('<b>x</b>', 'info'), 'info');
eq('safeClassToken rejects leading hyphen', safeClassToken('-broken', 'info'), 'info');
eq('safeClassToken rejects empty', safeClassToken('', 'info'), 'info');

/* isDataImageUrl (V2-51): only data:image/* attachment payloads. */
check('isDataImageUrl accepts data:image/png', isDataImageUrl('data:image/png;base64,AAAA'));
check('isDataImageUrl accepts data:image/svg+xml', isDataImageUrl('data:image/svg+xml,<svg/>'));
check('isDataImageUrl rejects javascript: URI', !isDataImageUrl('javascript:alert(1)'));
check('isDataImageUrl rejects foreign https image', !isDataImageUrl('https://evil.example/x.png'));
check('isDataImageUrl rejects protocol-relative', !isDataImageUrl('//evil.example/x.png'));
check('isDataImageUrl rejects empty', !isDataImageUrl(''));
check('isDataImageUrl rejects null', !isDataImageUrl(null));

/* PWA-6 (V2-50): the h() contract comment must document the innerHTML sink. */
const hStart = src.indexOf('function h(tag, attrs');
const hComment = hStart > 0 ? src.slice(Math.max(0, hStart - 900), hStart) : '';
check('h() is documented with the attribute contract incl. html/innerHTML sink',
  /html\s*→\s*innerHTML/i.test(hComment) && /PWA-6/.test(hComment));
check('h() routes text to textContent (DOM-only default)', /key === "text"\) node\.textContent = value/.test(src));

console.log(failures === 0 ? '\nAPP_GUARDS_TEST: ALL PASS' : `\nAPP_GUARDS_TEST: ${failures} FAILURE(S)`);
process.exit(failures === 0 ? 0 : 1);