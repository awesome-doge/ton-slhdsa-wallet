// SLH-DSA-SHA2-128s (FIPS 205) in plain JavaScript: key generation from a seed, and signing. No dependencies,
// runs in a browser and in Node. Prototype: not constant-time.
(function (root) {
  const K = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
  const IV = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const W = new Uint32Array(64);
  let COUNT = 0;
  function compress(st, blk, off) { // st: Uint32Array(8), updated in place
    COUNT++;
    for (let i = 0; i < 16; i++) W[i] = (blk[off + 4 * i] << 24) | (blk[off + 4 * i + 1] << 16) | (blk[off + 4 * i + 2] << 8) | blk[off + 4 * i + 3];
    for (let i = 16; i < 64; i++) { const a = W[i - 15], b = W[i - 2]; W[i] = (W[i - 16] + ((a >>> 7 | a << 25) ^ (a >>> 18 | a << 14) ^ (a >>> 3)) + W[i - 7] + ((b >>> 17 | b << 15) ^ (b >>> 19 | b << 13) ^ (b >>> 10))) | 0; }
    let a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
    for (let i = 0; i < 64; i++) {
      const t1 = (h + ((e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7)) + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
      const t2 = (((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    st[0] = (st[0] + a) | 0; st[1] = (st[1] + b) | 0; st[2] = (st[2] + c) | 0; st[3] = (st[3] + d) | 0; st[4] = (st[4] + e) | 0; st[5] = (st[5] + f) | 0; st[6] = (st[6] + g) | 0; st[7] = (st[7] + h) | 0;
  }
  // SHA-256 of `data` continuing from a state that has already absorbed `prior` bytes (a multiple of 64)
  function sha256From(st0, prior, data) {
    const st = new Uint32Array(st0); const n = data.length; const total = prior + n;
    if (!(total < 0x20000000)) throw new Error('sha256: 512 MiB or more is not hashed here'); // the length field below is written in 32 bits
    const padded = new Uint8Array(((n + 9 + 63) >> 6) << 6); padded.set(data); padded[n] = 0x80;
    const bits = total * 8; const L = padded.length; padded[L - 4] = bits >>> 24; padded[L - 3] = bits >>> 16; padded[L - 2] = bits >>> 8; padded[L - 1] = bits;
    for (let o = 0; o < L; o += 64) compress(st, padded, o);
    const out = new Uint8Array(32); for (let i = 0; i < 8; i++) { out[4 * i] = st[i] >>> 24; out[4 * i + 1] = st[i] >>> 16; out[4 * i + 2] = st[i] >>> 8; out[4 * i + 3] = st[i]; }
    return out;
  }
  const sha256 = (data) => sha256From(IV, 0, data);
  const cat = (...p) => { let n = 0; for (const x of p) n += x.length; const o = new Uint8Array(n); let k = 0; for (const x of p) { o.set(x, k); k += x.length; } return o; };
  function hmac(key, msg) { const k = new Uint8Array(64); k.set(key); const i = k.map((x) => x ^ 0x36), o = k.map((x) => x ^ 0x5c); return sha256(cat(o, sha256(cat(i, msg)))); }

  const N = 16, HP = 9, D = 7, A = 12, KF = 14, LEN = 35;
  // compressed address: layer 1 | tree 8 | type 1 | word1 4 | word2 4 | word3 4
  function adrs(layer, tree, type, w1, w2, w3) { const a = new Uint8Array(22); a[0] = layer; let t = BigInt(tree); for (let i = 8; i >= 1; i--) { a[i] = Number(t & 255n); t >>= 8n; } a[9] = type; const dv = new DataView(a.buffer); dv.setUint32(10, w1); dv.setUint32(14, w2); dv.setUint32(18, w3); return a; }
  function ctx(pkSeed) { const st = new Uint32Array(IV); const blk = new Uint8Array(64); blk.set(pkSeed); compress(st, blk, 0); return st; } // state after PK.seed || 48 zero bytes
  const T = (c, a, m) => sha256From(c, 64, cat(a, m)).subarray(0, N); // F, H, T_l and PRF all have this shape

  function wotsChainEnds(c, skSeed, layer, tree, kp, stepsFor) { // returns the LEN values after stepsFor(i) steps from the secret
    const out = [];
    for (let i = 0; i < LEN; i++) {
      let x = T(c, adrs(layer, tree, 5, kp, i, 0), skSeed); const s = stepsFor(i);
      for (let j = 0; j < s; j++) x = T(c, adrs(layer, tree, 0, kp, i, j), x);
      out.push(x);
    }
    return out;
  }
  const wotsPk = (c, skSeed, layer, tree, kp) => T(c, adrs(layer, tree, 1, kp, 0, 0), cat(...wotsChainEnds(c, skSeed, layer, tree, kp, () => 15)));
  function digits(m) { const d = []; let sum = 0; for (const b of m) { d.push(b >> 4, b & 15); } for (const x of d) sum += 15 - x; d.push((sum >> 8) & 15, (sum >> 4) & 15, sum & 15); return d; }
  // one XMSS tree: all 2^HP leaves, the root, and the path for `leaf`
  function xmss(c, skSeed, layer, tree, leaf) {
    let level = []; for (let i = 0; i < (1 << HP); i++) level.push(wotsPk(c, skSeed, layer, tree, i));
    const auth = []; let idx = leaf;
    for (let z = 1; z <= HP; z++) { auth.push(level[idx ^ 1]); const next = []; for (let i = 0; i < level.length; i += 2) next.push(T(c, adrs(layer, tree, 2, 0, z, i >> 1), cat(level[i], level[i + 1]))); level = next; idx >>= 1; }
    return { root: level[0], auth };
  }
  function keygen(seed48) { // seed48 = SK.seed || SK.prf || PK.seed (16 bytes each)
    const skSeed = seed48.subarray(0, 16), skPrf = seed48.subarray(16, 32), pkSeed = seed48.subarray(32, 48); const c = ctx(pkSeed);
    const pkRoot = xmss(c, skSeed, D - 1, 0n, 0).root;
    return { skSeed, skPrf, pkSeed, pkRoot, publicKey: cat(pkSeed, pkRoot) };
  }
  function sign(key, msg, optRand) { // pure mode, empty context: M' = 0x00 0x00 || msg
    const { skSeed, skPrf, pkSeed, pkRoot } = key; const c = ctx(pkSeed); const M = cat(new Uint8Array(2), msg);
    const R = hmac(skPrf, cat(optRand || pkSeed, M)).subarray(0, N);
    const dg = sha256(cat(R, pkSeed, sha256(cat(R, pkSeed, pkRoot, M)), new Uint8Array(4))).subarray(0, 30);
    let md = 0n; for (let i = 0; i < 21; i++) md = (md << 8n) | BigInt(dg[i]);
    let tree = 0n; for (let i = 21; i < 28; i++) tree = (tree << 8n) | BigInt(dg[i]); tree &= (1n << 54n) - 1n;
    let leaf = ((dg[28] << 8) | dg[29]) & 511;
    const parts = [R]; const roots = [];
    for (let i = 0; i < KF; i++) { // FORS
      const ind = Number((md >> BigInt(12 * (13 - i))) & 4095n);
      const sk = (j) => T(c, adrs(0, tree, 6, leaf, 0, (i << A) + j), skSeed);
      parts.push(sk(ind));
      let level = []; for (let j = 0; j < (1 << A); j++) level.push(T(c, adrs(0, tree, 3, leaf, 0, (i << A) + j), sk(j)));
      let idx = ind;
      for (let z = 1; z <= A; z++) { parts.push(level[idx ^ 1]); const next = []; const base = i << (A - z); for (let j = 0; j < level.length; j += 2) next.push(T(c, adrs(0, tree, 3, leaf, z, base + (j >> 1)), cat(level[j], level[j + 1]))); level = next; idx >>= 1; }
      roots.push(level[0]);
    }
    let node = T(c, adrs(0, tree, 4, leaf, 0, 0), cat(...roots));
    for (let layer = 0; layer < D; layer++) { // hypertree
      const dgt = digits(node); parts.push(...wotsChainEnds(c, skSeed, layer, tree, leaf, (i) => dgt[i]));
      const x = xmss(c, skSeed, layer, tree, leaf); parts.push(...x.auth); node = x.root;
      leaf = Number(tree & 511n); tree >>= 9n;
    }
    return cat(...parts);
  }
  // Verification (FIPS 205 Algorithm 20, pure mode, empty context). Also returns the number of WOTS+ chain steps the
  // verifier walks, which is what the cost of verifying a given signature depends on.
  function verify(publicKey, msg, sig) {
    if (publicKey.length !== 2 * N || sig.length !== N * (1 + KF * (1 + A) + D * (LEN + HP))) return { ok: false, steps: 0 };
    const pkSeed = publicKey.subarray(0, N), pkRoot = publicKey.subarray(N); const c = ctx(pkSeed); const M = cat(new Uint8Array(2), msg); let p = 0; const take = () => sig.subarray(p, p += N);
    const R = take(); const dg = sha256(cat(R, pkSeed, sha256(cat(R, pkSeed, pkRoot, M)), new Uint8Array(4))).subarray(0, 30);
    let md = 0n; for (let i = 0; i < 21; i++) md = (md << 8n) | BigInt(dg[i]);
    let tree = 0n; for (let i = 21; i < 28; i++) tree = (tree << 8n) | BigInt(dg[i]); tree &= (1n << 54n) - 1n;
    let leaf = ((dg[28] << 8) | dg[29]) & 511; const roots = []; let steps = 0;
    for (let i = 0; i < KF; i++) { const ind = Number((md >> BigInt(12 * (13 - i))) & 4095n); let idx = (i << A) + ind; let node = T(c, adrs(0, tree, 3, leaf, 0, idx), take());
      for (let z = 1; z <= A; z++) { const a = take(); const right = idx & 1; idx >>= 1; node = T(c, adrs(0, tree, 3, leaf, z, idx), right ? cat(a, node) : cat(node, a)); } roots.push(node); }
    let node = T(c, adrs(0, tree, 4, leaf, 0, 0), cat(...roots));
    for (let layer = 0; layer < D; layer++) { const dgt = digits(node); const ends = [];
      for (let i = 0; i < LEN; i++) { let x = take(); for (let j = dgt[i]; j < 15; j++) x = T(c, adrs(layer, tree, 0, leaf, i, j), x); steps += 15 - dgt[i]; ends.push(x); }
      node = T(c, adrs(layer, tree, 1, leaf, 0, 0), cat(...ends)); let idx = leaf;
      for (let z = 1; z <= HP; z++) { const a = take(); const right = idx & 1; idx >>= 1; node = T(c, adrs(layer, tree, 2, 0, z, idx), right ? cat(a, node) : cat(node, a)); }
      leaf = Number(tree & 511n); tree >>= 9n; }
    let same = true; for (let i = 0; i < N; i++) if (node[i] !== pkRoot[i]) same = false; return { ok: same, steps };
  }
  const api = { keygen, sign, verify, sha256, count: () => COUNT, reset: () => { COUNT = 0; } };
  if (typeof module !== 'undefined') module.exports = api; else root.SLH = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
