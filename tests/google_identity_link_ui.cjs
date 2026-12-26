const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');

const staff = readFileSync('static/index.html', 'utf8');
const adminStaff = readFileSync('static/admin-staff.html', 'utf8');
const web = readFileSync('src/web.rs', 'utf8');
const oidc = readFileSync('src/google_oidc.rs', 'utf8');

assert.match(staff, /id="google-identity-status"/, 'staff can see Google login link status');
assert.match(staff, /id="google-identity-connect"/, 'staff can start account linking');
assert.match(staff, /id="google-identity-disconnect"/, 'staff can disconnect Google login');
assert.match(staff, /Googleカレンダー連携とは別/, 'Google login and Calendar links are clearly separated');
assert.match(staff, /api\('\/api\/staff\/me\/google-identity'\)/, 'status is loaded for the current staff account');
assert.match(staff, /api\('\/api\/staff\/me\/google-identity\/connect',\s*\{\s*method:\s*'POST'/, 'link flow uses authenticated CSRF-protected API');
assert.match(staff, /api\('\/api\/staff\/me\/google-identity',\s*\{\s*method:\s*'DELETE'/, 'unlink flow uses authenticated CSRF-protected API');
assert.match(adminStaff, /id="google-identity-admin-status"/, 'admin can inspect staff Google link status');
assert.match(adminStaff, /id="unlink-google-identity"/, 'admin can unlink staff Google identity');
assert.match(adminStaff, /\/api\/admin\/staff\/\$\{encodeURIComponent\(staffId\)\}\/google-identity/, 'admin uses targeted staff Google identity API');
assert.match(adminStaff, /method:\s*'DELETE'[\s\S]*'x-csrf-token'/, 'admin unlink sends CSRF token');
assert.match(web, /pallog_google_link_state=.*Path=\/api\/auth\/google\/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=300/, 'link state cookie is short-lived and callback-scoped');
assert.match(web, /state_cookie_matches\(&query\.state, cookie\)/, 'callback chooses account link mode only for the matching state cookie');
assert.match(oidc, /link_google_identity_for_session\(pool, session, &claims\.sub\)/, 'explicit session linking binds only to the authenticated session');
assert.match(
  oidc,
  /resolve_or_bootstrap_google_staff_id\(\s*pool,\s*&claims\.sub,\s*claims\.email\.as_deref\(\),\s*claims\.email_verified,?\s*\)/,
  'login resolves subject first and bootstraps only verified email'
);
assert.doesNotMatch(oidc, /auth_identities[^\n]*email/, 'auth_identities never stores mutable email addresses');

console.log('google_identity_link_ui.cjs: 16 checks passed');
