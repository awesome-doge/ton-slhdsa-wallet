// Runs the checks (suite.js takes compiled code) against wallet.tolk.
const fs = require('fs'); const { compile } = require('../src/compile'); const { run } = require('./suite');
(async () => { const src = fs.readFileSync(__dirname + '/../contracts/wallet.tolk', 'utf8'); const code = await compile(src), code2 = await compile(src + '\nget fun version(): int { return 2; }\n'); const t0 = Date.now();
  const r = await run(code, { log: console.log, code2 }); console.log(`\n${r.pass} passed, ${r.failed.length} failed  (${((Date.now() - t0) / 1000).toFixed(0)} s)`); process.exit(r.failed.length ? 1 : 0); })().catch((e) => { console.log('ERROR', String(e.stack || e).split('\n').slice(0, 6).join('\n')); process.exit(1); });
