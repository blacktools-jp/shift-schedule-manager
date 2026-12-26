const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, '..', 'static', 'login.html'), 'utf8');
const start = html.indexOf('function safeOAuthReturnTo');
const end = html.indexOf('// end safeOAuthReturnTo');
assert.ok(start >= 0 && end > start, 'safeOAuthReturnTo must be delimited by its end marker');
const source = html.slice(start, end);
const context = { URL, window: { location: { origin: 'https://pallog.test' } } };
vm.createContext(context);
vm.runInContext(`${source}\nthis.safeOAuthReturnTo = safeOAuthReturnTo;`, context);
const check = context.safeOAuthReturnTo;

assert.equal(check('/oauth/authorize?a=1'), '/oauth/authorize?a=1');
assert.equal(check('https://evil.example/oauth/authorize?a=1'), null);
assert.equal(check('//evil/oauth/authorize?a=1'), null);
assert.equal(check('/oauth/authorizex?a=1'), null);
assert.equal(check('/oauth/authorize?a=1#x'), null);
assert.equal(check(null), null);
assert.equal(check(`/oauth/authorize?${'a'.repeat(4100)}`), null);
assert.match(html, /safeClockReturnTo\(query\.get\('return_to'\)\)\s*\|\|\s*safeOAuthReturnTo\(query\.get\('return_to'\)\)/);
console.log('oauth_login_ui: ok');
