// What the command-line wallet needs from a network, behind one interface:
//   globalId()            the network's id (ConfigParam 19): -239 mainnet, -3 testnet
//   prices()              { gas, fwd }: gas prices (ConfigParam 20, 21) and forwarding prices (24, 25), as the library takes them
//   account(address)      { state, balance, code, data }: code and data are Cells, or null when the account is not active
//   transactions(address) the account's latest transactions, newest first, each reduced by `reduce` below
//   time()                the time of the network's latest block, in seconds
//   send(boc)             hands an external message to the network; throws with the node's words when it is refused
// toncenter() talks to TON Center's API v2; sandbox() wraps a @ton/sandbox Blockchain, for tests that run offline.
const { Cell, Dictionary, loadTransaction, beginCell, storeMessage } = require('@ton/core');

const HOSTS = { mainnet: 'https://toncenter.com/api/v2', testnet: 'https://testnet.toncenter.com/api/v2' };
const IDS = { mainnet: -239, testnet: -3 };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// GasLimitsPrices: an optional flat prefix (0xd1), then one of the price records (0xdd, 0xde), each starting with the gas price
function gasOf(cell) {
  const s = cell.beginParse();
  let flatLimit = 0n, flatPrice = 0n;
  let tag = s.loadUint(8);
  if (tag === 0xd1) { flatLimit = s.loadUintBig(64); flatPrice = s.loadUintBig(64); tag = s.loadUint(8); }
  if (tag !== 0xdd && tag !== 0xde) throw new Error('gas prices in a form this tool does not know (tag 0x' + tag.toString(16) + ')');
  return { flatLimit, flatPrice, price: s.loadUintBig(64) };
}
// MsgForwardPrices (0xea): lump, bit and cell price
function fwdOf(cell) {
  const s = cell.beginParse();
  if (s.loadUint(8) !== 0xea) throw new Error('forwarding prices in a form this tool does not know');
  return { lump: s.loadUintBig(64), bit: s.loadUintBig(64), cell: s.loadUintBig(64) };
}
const pricesFrom = (param) => ({
  gas: { '0': gasOf(param(21)), '-1': gasOf(param(20)) },
  fwd: { '0': fwdOf(param(25)), '-1': fwdOf(param(24)) },
});

// one transaction, reduced to what the wallet reports
function reduce(tx) {
  const d = tx.description, m = tx.inMessage;
  const compute = d.type === 'generic' && d.computePhase.type === 'vm' ? d.computePhase : null;
  const action = d.type === 'generic' ? d.actionPhase : null;
  const body = m ? m.body.beginParse() : null;
  return {
    lt: tx.lt, now: tx.now, fees: tx.totalFees.coins,
    external: !!m && m.info.type === 'external-in',
    from: m && m.info.type === 'internal' ? m.info.src : null,
    op: body && body.remainingBits >= 32 ? body.loadUint(32) : null,
    bodyHash: m ? m.body.hash().toString('hex') : null,
    exit: compute ? compute.exitCode : null,
    actionCode: action ? action.resultCode : null,
    skipped: action ? action.skippedActions : 0,
    sent: tx.outMessagesCount,
  };
}

function toncenter(network, apiKey) {
  const host = HOSTS[network];
  if (!host) throw new Error('the network must be mainnet or testnet');
  const headers = { 'Content-Type': 'application/json' };
  if (apiKey) headers['X-API-Key'] = apiKey;
  let last = 0;
  // without a key TON Center allows one request a second: calls are spaced, and a 429 is tried again
  async function call(method, params, post) {
    for (let attempt = 0; ; attempt++) {
      const wait = last + (apiKey ? 120 : 1100) - Date.now();
      if (wait > 0) await sleep(wait);
      last = Date.now();
      let j;
      try {
        const url = host + '/' + method + (post ? '' : '?' + new URLSearchParams(params));
        const r = await fetch(url, post ? { method: 'POST', headers, body: JSON.stringify(params) } : { headers });
        j = await r.json();
      } catch (e) { j = { ok: false, code: 0, error: 'network: ' + e.message }; }
      if (j.ok) return j.result;
      if ((j.code === 429 || j.code === 0 || j.code >= 502) && attempt < 5) { await sleep(2500); continue; }
      throw new Error('TON Center, ' + method + ': ' + String(j.error || j.result || 'no answer').slice(0, 200));
    }
  }
  const param = async (id) => Cell.fromBase64((await call('getConfigParam', { config_id: id })).config.bytes);
  return {
    name: network,
    async globalId() { return (await param(19)).beginParse().loadInt(32); },
    async time() {
      const last = (await call('getMasterchainInfo', {})).last;
      return (await call('getBlockHeader', { workchain: last.workchain, shard: last.shard, seqno: last.seqno })).gen_utime;
    },
    async prices() { const c = {}; for (const id of [20, 21, 24, 25]) c[id] = await param(id); return pricesFrom((id) => c[id]); },
    async account(address) {
      const i = await call('getAddressInformation', { address: address.toRawString() });
      const active = i.state === 'active';
      return { state: i.state, balance: BigInt(i.balance), code: active ? Cell.fromBase64(i.code) : null, data: active ? Cell.fromBase64(i.data) : null };
    },
    async transactions(address, limit = 8) {
      const list = await call('getTransactions', { address: address.toRawString(), limit });
      return list.map((t) => reduce(loadTransaction(Cell.fromBase64(t.data).beginParse())));
    },
    async send(boc) { await call('sendBoc', { boc: boc.toString('base64') }, true); },
  };
}

// A @ton/sandbox Blockchain behind the same interface. `log` keeps what each account did, newest first.
function sandbox(bc, name = 'mainnet') {
  const log = new Map();
  const param = (id) => Dictionary.loadDirect(Dictionary.Keys.Int(32), Dictionary.Values.Cell(), bc.config).get(id);
  return {
    name, bc,
    async globalId() { return param(19).beginParse().loadInt(32); },
    async time() { return bc.now; },
    async prices() { return pricesFrom(param); },
    async account(address) {
      const c = await bc.getContract(address), s = c.accountState;
      const active = !!s && s.type === 'active';
      return { state: active ? 'active' : (s ? s.type : 'uninitialized'), balance: c.balance, code: active ? s.state.code : null, data: active ? s.state.data : null };
    },
    async transactions(address, limit = 8) { return (log.get(address.toRawString()) || []).slice(0, limit); },
    async send(boc) {
      let out;
      try { out = await bc.sendMessage(Cell.fromBoc(boc)[0]); }
      catch (e) { throw new Error(e.exitCode !== undefined ? 'refused by the contract before acceptance, exit ' + e.exitCode : String(e.message)); }
      for (const tx of out.transactions) {
        const key = '0:' + tx.address.toString(16).padStart(64, '0');
        log.set(key, [reduce(tx), ...(log.get(key) || [])]);
      }
    },
  };
}

module.exports = { toncenter, sandbox, IDS, reduce };
