const assert = require('node:assert/strict');
const fs = require('node:fs');

const html = fs.readFileSync(new URL('../static/clock-kiosk.html', `file://${__filename}`), 'utf8');

assert.match(html, /店舗QRキオスク/);
assert.match(html, /id="clock-kiosk-store"/);
assert.match(html, /id="clock-kiosk-qr"/);
assert.match(html, /id="clock-kiosk-status"/);
assert.ok(html.includes('/api/clock-kiosk/device'));
assert.ok(html.includes('/api/clock-kiosk/stores/'));
assert.ok(html.includes('/qr`'));
assert.match(html, /店舗タブレットとして登録されていません/);
assert.match(html, /QR表示端末の登録を管理者に依頼してください/);
assert.match(html, /window\.PalLogQrCode\.encode/);
assert.match(html, /setInterval/);
assert.match(html, /no-store|cache: 'no-store'/);
assert.doesNotMatch(html, /pallog_clock_kiosk|clockQrToken|deviceToken/);
assert.doesNotMatch(html, /innerHTML|outerHTML/);

const qrSource = fs.readFileSync(new URL('../static/qr-code.js', `file://${__filename}`), 'utf8');
assert.match(html, /<script src="\/qr-code\.js"><\/script>/);
assert.match(qrSource, /function encode\(text\)/);
assert.match(qrSource, /error correction L/);

const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
assert.ok(script, 'kiosk page should have an inline script');
new Function(script);

console.log('clock kiosk UI contract passed');
