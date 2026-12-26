const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync('static/admin-shift-builder.html', 'utf8');
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
const validTime = html.match(/^      function isValidShiftTime\(value\) \{[\s\S]*?^      \}/m);
const validate = html.match(/^      function validHeadcountRule\(weekday, startTime, endTime, requiredCount\) \{[\s\S]*?^      \}/m);
const overlaps = html.match(/^      function headcountRuleOverlaps\(weekday, startTime, endTime\) \{[\s\S]*?^      \}/m);
const api = html.match(/^      async function api\(url, options = \{\}\) \{[\s\S]*?^      \}/m);
const loader = html.match(/^      async function refreshHeadcountRules\(\) \{[\s\S]*?^      \}/m);
const saver = html.match(/^      async function saveHeadcountRule\(\) \{[\s\S]*?^      \}/m);
const deleter = html.match(/^      async function deleteHeadcountRule\(rule\) \{[\s\S]*?^      \}/m);
const templateLoader = html.match(/^      async function refreshHeadcountTemplateData\(\) \{[\s\S]*?^      \}/m);
const templateSaver = html.match(/^      async function saveHeadcountTemplate\(\) \{[\s\S]*?^      \}/m);
const templateApplier = html.match(/^      async function applyHeadcountTemplate\(\) \{[\s\S]*?^      \}/m);
const templateDeleter = html.match(/^      async function deleteHeadcountTemplate\(\) \{[\s\S]*?^      \}/m);

for (const [name, match] of Object.entries({ validTime, validate, overlaps, api, loader, saver, deleter, templateLoader, templateSaver, templateApplier, templateDeleter })) {
  assert.ok(match, `${name} should be defined`);
}

const context = { state: { headcountRules: [{ weekday: 2, startTime: '09:00', endTime: '12:00' }] } };
vm.runInNewContext(`${validTime[0]}\n${validate[0]}\n${overlaps[0]}\nglobalThis.valid = validHeadcountRule; globalThis.overlaps = headcountRuleOverlaps;`, context);
assert.equal(context.valid(2, '09:00', '12:00', 2), true);
assert.equal(context.valid(7, '09:00', '12:00', 2), false);
assert.equal(context.valid(2, '12:00', '09:00', 2), false);
assert.equal(context.valid(2, '09:00', '12:00', 0), false);
assert.equal(context.overlaps(2, '11:30', '13:00'), true);
assert.equal(context.overlaps(2, '12:00', '14:00'), false);
assert.equal(context.overlaps(2, '09:00', '13:00'), false);

assert.match(html, /<details class="panel" id="headcount-settings">/);
assert.match(html, /id="headcount-weekday"/);
assert.match(html, /id="headcount-start"/);
assert.match(html, /id="headcount-end"/);
assert.match(html, /id="headcount-count"/);
assert.match(html, /id="headcount-template-name"/);
assert.match(html, /id="headcount-template-select"/);
assert.match(html, /id="headcount-month-list"/);
assert.match(loader[0], /\/api\/admin\/stores\/\$\{encodeURIComponent\(storeId\)\}\/headcount-rules/);
assert.match(loader[0], /設定を読み込めませんでした/);
assert.match(saver[0], /headcount-rules\/\$\{weekday\}\/\$\{encodeURIComponent\(startTime\)\}/);
assert.match(saver[0], /method: 'PUT'/);
assert.match(saver[0], /保存できませんでした/);
assert.match(deleter[0], /method: 'DELETE'/);
assert.match(deleter[0], /削除できませんでした/);
assert.match(templateLoader[0], /headcount-templates/);
assert.match(templateLoader[0], /headcount-months/);
assert.match(templateLoader[0], /headcountTemplateDataReady = false/);
assert.match(templateSaver[0], /method: 'POST'/);
assert.match(templateSaver[0], /保存できませんでした/);
assert.match(templateApplier[0], /window\.confirm/);
assert.match(templateApplier[0], /headcount-template/);
assert.match(templateApplier[0], /method: 'PUT'/);
assert.match(templateApplier[0], /適用できませんでした/);
assert.match(templateDeleter[0], /method: 'DELETE'/);
assert.match(templateDeleter[0], /適用済み設定は保持/);
assert.match(api[0], /headers\['x-csrf-token'\] = csrfToken\(\)/);
assert.match(html, /refreshHeadcountRules\(\);/);
assert.match(html, /@media\(max-width:760px\)[\s\S]*?\.headcount-form/);
assert.match(html, /@media\(max-width:760px\)[\s\S]*?\.headcount-template-tools/);
assert.ok(scripts.length, 'the admin shift builder should contain inline JavaScript');
assert.doesNotThrow(() => new vm.Script(scripts.at(-1)[1]));

console.log('store headcount rule and template UI behavior passed');
