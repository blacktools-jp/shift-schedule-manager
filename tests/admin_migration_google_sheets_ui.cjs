const assert = require('node:assert/strict');
const fs = require('node:fs');

const helper = require('../static/migration-sheets.js');
const html = fs.readFileSync('static/admin.html', 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];

assert.ok(script, 'admin dashboard should retain its migration UI script');
new Function(script);
assert.equal(helper.scope, 'https://www.googleapis.com/auth/spreadsheets.readonly');

const id = '1Abcdefghijklmnopqrstuvwxyz_0123456789-ABCD';
assert.equal(
  helper.parseSpreadsheetId(`https://docs.google.com/spreadsheets/d/${id}/edit?gid=588930324#gid=588930324`),
  id,
);
assert.equal(helper.parseSpreadsheetId(`https://docs.google.com/spreadsheets/d/${id}`), id);
for (const link of [
  `http://docs.google.com/spreadsheets/d/${id}/edit`,
  `https://docs.google.com.evil.example/spreadsheets/d/${id}/edit`,
  `https://evil.example/spreadsheets/d/${id}/edit`,
  `https://docs.google.com:444/spreadsheets/d/${id}/edit`,
  `https://user@docs.google.com/spreadsheets/d/${id}/edit`,
  `https://docs.google.com/drive/folders/${id}`,
  `https://docs.google.com/spreadsheets/d/${id}/edit/extra`,
]) {
  assert.equal(helper.parseSpreadsheetId(link), null, link);
}

for (const id of [
  'migration-google-link',
  'migration-google-store-id',
  'migration-google-one-store',
  'migration-google-inspect',
  'migration-google-unsupported-ack',
  'migration-google-dry-run',
  'migration-google-apply',
  'migration-google-cancel',
]) assert.ok(html.includes(`id="${id}"`), `missing Google Sheets UI control ${id}`);

assert.match(html, /\/api\/admin\/migration\/google\/start/);
assert.match(html, /\/api\/admin\/migration\/google\/state/);
assert.match(html, /\/api\/admin\/migration\/google\/cancel/);
assert.match(html, /\/api\/admin\/migration\/google\/dry-run/);
assert.match(html, /\/api\/admin\/migration\/google\/apply/);
assert.match(html, /authorizationReady === true/);
assert.match(html, /最初の確認で1回だけ/);
assert.match(html, /help\/google-sheets/);
assert.match(html, /accounts\.google\.com/);
assert.match(html, /code_challenge_method.*S256/);
assert.match(html, /CLOCK_QR_SEED/);
assert.match(html, /autoBreakEnabled/);
assert.match(html, /class="migration-consent"/);
assert.match(html, /migration-consent input\[type=checkbox\]/);
assert.match(html, /if \(migrationGooglePhase === 'dry_run'\) \{\s*migrationGooglePhase = 'inspected'/);
assert.doesNotMatch(html, /再認証して一括取込|再認証後に/);
assert.doesNotMatch(html, /localStorage|sessionStorage|access_token|googleapis\.com\/v4\/spreadsheets/);
assert.doesNotMatch(html, /innerHTML|outerHTML/);

const guide = fs.readFileSync('static/google-sheets-help.html', 'utf8');
assert.match(guide, /navigator\.canShare/);
assert.match(guide, /navigator\.share/);
assert.match(guide, /pallog-google-sheets-step-/);
assert.match(guide, /合成例だけ/);
assert.doesNotMatch(guide, /access_token|CLOCK_QR_SEED|staff@example\.com/);

console.log('admin Google Sheets migration UI contract passed');
