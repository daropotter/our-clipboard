const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const directory = path.join(__dirname, '../workflows');

// PowerShell and cmd run a step to its end and report only its last command.
for (const name of fs.readdirSync(directory).filter((file) => /\.ya?ml$/.test(file))) {
  test(`a command which fails always fails its step in ${name}`, () => {
    const workflow = fs.readFileSync(path.join(directory, name), 'utf8');
    if (/windows/i.test(workflow)) {
      assert.match(workflow, /^defaults:\n  run:\n    shell: bash\n/m);
    }
    for (const [, shell] of workflow.matchAll(/^[\s-]*shell:\s*(.*?)\s*$/gm)) {
      assert.equal(shell, 'bash');
    }
  });
}
