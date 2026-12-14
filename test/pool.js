// Where do the secrets lie in memory? A structural check used by libtest.js and keystest.js.
//
// Node gives small Buffers (Buffer.from, Buffer.concat, Buffer.allocUnsafe, and a STRING given as a key to crypto.createHmac)
// a slice of one shared block, the pool. Whoever holds ANY pooled Buffer holds the whole block through `.buffer`, and a print
// with hidden properties shown prints it. So a secret must never be written to the pool, and an object the library hands out
// must not reach a block of memory that holds a secret next to other things.
//
// start() makes the pool one block of 8 MiB, so that everything pooled during the tour lies in blocks this file sees (it notes
// the current block after every call; a call would have to pool more than 8 MiB to hide a block from it). after(name, result)
// then looks, as BYTES, for every secret in every block noted and in every ArrayBuffer reachable from `result` (own properties,
// symbols, getters of its classes, Map and Set entries), and as hex or base64 in every string, and as a number in every BigInt,
// reachable the same way (what a print of `result` can show, without printing 8 MiB blocks as text).
// A secret may be reached only as a buffer of its own: a block exactly as long as the secret.
// Limit, stated: a secret that arrives as a JavaScript STRING (the words, the password) is outside this check and cannot be wiped.
const BIG = 8 << 20;
// A block HOLDS a secret when, at some offset, a quarter of the secret's bytes (eight at least) stand in their places. Neither
// the whole secret nor any unbroken run of it is asked for: a copy with bytes knocked out here and there is still found. A
// byte value the secret repeats counts for less (the threshold is at least twice the largest repeat), so a run of one value
// is not taken for the secret. A secret shorter than eight bytes is looked for whole.
// Limit, stated: a copy that keeps fewer bytes than the threshold (7 of 32, 15 of 64; a quarter of a text) is not seen.
const index = (s, part) => { const at = new Array(256); let flat = 0; for (let i = 0; i < s.length; i++) { (at[s[i]] || (at[s[i]] = [])).push(i); flat = Math.max(flat, at[s[i]].length); } return { at, need: Math.min(s.length, Math.max(8, Math.ceil(s.length * part), 2 * flat)) }; };
const ZERO = Buffer.alloc(65536);
const scan = (b, s, part) => { if (s.length < 8) return b.indexOf(s) >= 0; let hi = b.length; while (hi > 0) { const lo = Math.max(0, hi - 65536); if (b.subarray(lo, hi).equals(ZERO.subarray(0, hi - lo))) hi = lo; else break; } if (hi < 8) return false;
  const { at, need } = index(s, part), L = s.length, count = new Uint8Array(hi + L); for (let j = 0; j < hi; j++) { const l = at[b[j]]; if (l) for (let k = 0; k < l.length; k++) if (++count[j - l[k] + L] >= need) return true; } return false; };
// a secret that is text (the words, a password) agrees with other text by chance in many places: three quarters of it are asked for
const holdsBytes = (b, s) => scan(Buffer.isBuffer(b) ? b : Buffer.from(b), s, s.every((x) => x > 31 && x < 127) ? 3 / 4 : 1 / 4);
// the same for a secret written out as hex in a text: three eighths of its digits in their places (digits agree by chance far more often than bytes)
const showsHex = (lowText, s) => scan(Buffer.from(lowText, 'latin1'), Buffer.from(s.toString('hex'), 'latin1'), 3 / 8);
function reach(root) { const seen = new Set(), bufs = new Set(), texts = [], todo = [root]; let n = 0;
  while (todo.length && n < 200000) { const x = todo.pop(); if (typeof x === 'string') { if (x.length >= 16) texts.push(x); continue; } if (typeof x === 'bigint') { texts.push(x.toString(16)); continue; } if (x === null || (typeof x !== 'object' && typeof x !== 'function') || seen.has(x)) continue; seen.add(x); n++;
    if (x instanceof ArrayBuffer || (typeof SharedArrayBuffer !== 'undefined' && x instanceof SharedArrayBuffer)) { bufs.add(x); continue; } if (ArrayBuffer.isView(x)) { bufs.add(x.buffer); continue; }
    if (x instanceof Map) for (const [k, v] of x) todo.push(k, v); else if (x instanceof Set) for (const v of x) todo.push(v);
    for (let o = x, own = true; o && o !== Object.prototype && o !== Function.prototype && o !== Array.prototype; o = Object.getPrototypeOf(o), own = false) for (const k of Reflect.ownKeys(o)) { const d = Object.getOwnPropertyDescriptor(o, k); if (!d) continue;
      if ('value' in d) { if (own) todo.push(d.value); } else if (d.get && typeof x !== 'function') { try { todo.push(d.get.call(x)); } catch (e) { /* a getter that refuses shows nothing */ } } } }
  return { bufs, texts }; }
function start(secrets) { // secrets: { name: Buffer }, each in memory of its own (never pooled by the caller)
  const before = Buffer.poolSize; Buffer.poolSize = BIG; for (let i = 0; i < 4; i++) Buffer.allocUnsafe(4000); const pools = new Set([Buffer.allocUnsafe(1).buffer]); const big = [...pools][0].byteLength === BIG;
  const list = Object.entries(secrets).map(([name, s]) => ({ name, s })); const found = [];
  const holds = holdsBytes;
  const scanPools = (at) => { pools.add(Buffer.allocUnsafe(1).buffer); for (const p of pools) for (const { name, s } of list) if (holds(p, s)) { const m = `${name} lies in the shared pool after ${at}`; if (!found.some((f) => f.startsWith(name + ' lies in the shared pool'))) found.push(m); } };
  return { big, found,
    add(name, s) { list.push({ name, s }); },
    // `carries`: the names of secrets this result is MEANT to hand over (they may then be printed, but still only as buffers of their own)
    after(at, result, carries = []) { scanPools(at);
      const r = reach(result); for (const ab of r.bufs) for (const { name, s } of list) if (ab.byteLength !== s.length && holds(ab, s)) found.push(`${at}: what it returns reaches a block of ${ab.byteLength} bytes that holds ${name}`);
      const text = r.texts.join('|'), low = text.toLowerCase(); const shown = (s) => showsHex(low, s) || text.includes(s.toString('base64').slice(0, 14)) || text.includes(s.toString('base64url').slice(0, 14));
      for (const { name, s } of list) { if (carries.includes(name)) continue; if (shown(s)) found.push(`${at}: a string or number it returns shows ${name}`); else if ([...r.bufs].some((ab) => ab.byteLength === s.length && holds(ab, s))) found.push(`${at}: it hands out ${name}`); }
      return result; },
    stop() { Buffer.poolSize = before; return found; } }; }
// a string as bytes in memory of its own (Buffer.from(string) would put it in the pool)
const own = (str) => { const b = Buffer.allocUnsafeSlow(Buffer.byteLength(str, 'utf8')); b.write(str, 'utf8'); return b; };
module.exports = { start, reach, own, BIG, holds: holdsBytes, showsHex };
