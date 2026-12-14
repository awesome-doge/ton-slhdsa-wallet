// Randomness for the TEST files, so that a failing run can be run again with the same draws.
//   PQ_TEST_SEED=<text>   the seed (a fresh random one when not set; every test file prints the one it used)
//   PQ_TEST_NOW=<seconds> the chain time the tests start from (the wall clock when not set; printed too)
// What this does NOT cover, because it is drawn outside the test files: keys and signatures made by OpenSSL (`nativeKey`),
// the randomiser of the plain-JS signer, the tags of new ticket chains, and new mnemonics. A check whose outcome depends on
// one of those (in practice: how much gas one signature costs) is not made repeatable by the seed.
// One exception: test/libtest.js answers the library's crypto.randomBytes from the seed for the length of its run, so there the
// randomisers and the tags are repeatable too; the keys and signatures OpenSSL makes in that file are not (they stand inside
// named checks, where a wrong one fails the check and does not stop the file).
const crypto = require('crypto');
function testRandom(name = '') { const seed = process.env.PQ_TEST_SEED || crypto.randomBytes(8).toString('hex'); const key = crypto.createHash('sha256').update('pq test ' + seed + '/' + name).digest(); let n = 0;
  const bytes = (len) => { const out = []; for (let got = 0; got < len; got += 32) out.push(crypto.createHmac('sha256', key).update(String(n++)).digest()); return Buffer.concat(out).subarray(0, len); };
  // int(max) -> 0 .. max-1; int(min, max) -> min .. max-1 (the two forms of crypto.randomInt)
  const int = (a, b) => { const [min, max] = b === undefined ? [0, a] : [a, b]; return min + Number(BigInt('0x' + bytes(8).toString('hex')) % BigInt(max - min)); };
  const now = process.env.PQ_TEST_NOW ? Number(process.env.PQ_TEST_NOW) : Math.floor(Date.now() / 1000); if (!Number.isInteger(now)) throw new Error('PQ_TEST_NOW must be whole seconds');
  return { seed, now, bytes, int, describe: `PQ_TEST_SEED=${seed} PQ_TEST_NOW=${now}` }; }
module.exports = { testRandom };
