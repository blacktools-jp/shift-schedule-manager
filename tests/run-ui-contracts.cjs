const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const repositoryRoot = path.resolve(__dirname, '..');
const contractFiles = fs.readdirSync(__dirname)
  .filter((name) => name.endsWith('.cjs') && name !== 'admin_browser_ui.cjs' && name !== 'run-ui-contracts.cjs')
  .sort();

if (contractFiles.length === 0) throw new Error('No UI contract tests were found.');

const failures = [];
for (const file of contractFiles) {
  const result = spawnSync(process.execPath, [path.join(__dirname, file)], {
    cwd: repositoryRoot,
    encoding: 'utf8',
  });

  if (result.status === 0) {
    process.stdout.write(`PASS ${file}\n`);
    continue;
  }

  failures.push(file);
  process.stderr.write(`FAIL ${file}\n`);
  if (result.stdout) process.stderr.write(result.stdout);
  if (result.stderr) process.stderr.write(result.stderr);
  if (result.error) process.stderr.write(`${result.error.message}\n`);
}

const passed = contractFiles.length - failures.length;
console.log(`UI contract tests: ${passed}/${contractFiles.length} passed`);
if (failures.length > 0) {
  console.error(`Failed: ${failures.join(', ')}`);
  process.exitCode = 1;
}
