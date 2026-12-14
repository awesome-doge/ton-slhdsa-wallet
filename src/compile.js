// Compiles a Tolk source string with the official compiler (@ton/tolk-js) and returns the code cell.
const { runTolkCompiler } = require('@ton/tolk-js'); const { Cell } = require('@ton/core');
module.exports.compile = async (src) => { const r = await runTolkCompiler({ entrypointFileName: 'wallet.tolk', fsReadCallback: (p) => { if (p.endsWith('wallet.tolk')) return src; throw new Error('unexpected import ' + p); } });
  if (r.status !== 'ok') throw new Error(r.message.slice(0, 900)); return Cell.fromBoc(Buffer.from(r.codeBoc64, 'base64'))[0]; };
