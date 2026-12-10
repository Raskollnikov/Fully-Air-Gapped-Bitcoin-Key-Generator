import { WORDLIST } from "./wordlist.js";

const IS_BROWSER =
  typeof window !== "undefined" && typeof document !== "undefined";

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const Gx = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const Gy = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

const EXT_PUB_VERSIONS = {
  xpub: 0x0488b21e,
  ypub: 0x049d7cb2,
  zpub: 0x04b24746,
};

const EXT_PRIV_VERSIONS = {
  xprv: 0x0488ade4,
  yprv: 0x049d7878,
  zprv: 0x04b2430c,
};

function esc(s) {
  return String(s).replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
}
function parsePath(path) {
  if (typeof path !== "string" || !/^m(\/\d{1,10}['h]?)*$/.test(path.trim()))
    throw new Error("invalid derivation path: " + String(path).slice(0, 60));
  return path
    .trim()
    .split("/")
    .slice(1)
    .map((p) => {
      const n = parseInt(p, 10);
      if (n >= 0x80000000) throw new Error("path index must be < 2^31");
      return /['h]$/.test(p) ? n + 0x80000000 : n;
    });
}
function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
function hexToBytes(hex) {
  if (
    typeof hex !== "string" ||
    hex.length % 2 !== 0 ||
    !/^[0-9a-fA-F]*$/.test(hex)
  )
    throw new Error("hexToBytes: invalid hex string");
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2)
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  return bytes;
}
function bigIntToBytes32(n) {
  if (typeof n !== "bigint" || n < 0n || n >= 1n << 256n)
    throw new Error("bigIntToBytes32: value out of range");
  return hexToBytes(n.toString(16).padStart(64, "0"));
}
function bytesToBigInt(bytes) {
  return BigInt("0x" + bytesToHex(bytes));
}
function concatBytes(...arrays) {
  const total = arrays.reduce((s, a) => s + a.length, 0);
  const r = new Uint8Array(total);
  let o = 0;
  for (const a of arrays) {
    r.set(a, o);
    o += a.length;
  }
  return r;
}
async function sha256(data) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}
async function sha256d(data) {
  return sha256(await sha256(data));
}

function ripemd160(msg) {
  const RL = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6,
    15, 3, 12, 0, 9, 5, 2, 14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13,
    11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2, 4, 0, 5, 9,
    7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
  ];
  const RR = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5,
    10, 14, 15, 8, 12, 4, 9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10,
    0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14, 12, 15, 10,
    4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
  ];
  const SL = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9,
    7, 15, 7, 12, 15, 9, 11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13,
    6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, 9,
    15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
  ];
  const SR = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8,
    9, 11, 7, 7, 12, 7, 6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14,
    13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8, 8, 5,
    12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
  ];
  const KL = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
  const KR = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];
  function f(j, x, y, z) {
    if (j < 16) return (x ^ y ^ z) >>> 0;
    if (j < 32) return ((x & y) | (~x & z)) >>> 0;
    if (j < 48) return ((x | ~y) ^ z) >>> 0;
    if (j < 64) return ((x & z) | (y & ~z)) >>> 0;
    return (x ^ (y | ~z)) >>> 0;
  }
  function rol32(x, n) {
    return ((x << n) | (x >>> (32 - n))) >>> 0;
  }
  function add32(...a) {
    return a.reduce((s, v) => (s + v) >>> 0, 0);
  }
  if (!(msg instanceof Uint8Array)) msg = new Uint8Array(msg);
  const len = msg.length,
    bitLen = len * 8;
  const padLen = len % 64 < 56 ? 56 - (len % 64) : 120 - (len % 64);
  const padded = new Uint8Array(len + padLen + 8);
  padded.set(msg);
  padded[len] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(len + padLen, bitLen >>> 0, true);
  dv.setUint32(len + padLen + 4, Math.floor(bitLen / 0x100000000), true);
  let h0 = 0x67452301,
    h1 = 0xefcdab89,
    h2 = 0x98badcfe,
    h3 = 0x10325476,
    h4 = 0xc3d2e1f0;
  for (let i = 0; i < padded.length; i += 64) {
    const W = new Array(16);
    for (let j = 0; j < 16; j++) W[j] = dv.getUint32(i + j * 4, true);
    let al = h0,
      bl = h1,
      cl = h2,
      dl = h3,
      el = h4,
      ar = h0,
      br = h1,
      cr = h2,
      dr = h3,
      er = h4;
    for (let j = 0; j < 80; j++) {
      let T = add32(al, f(j, bl, cl, dl), W[RL[j]], KL[Math.floor(j / 16)]);
      T = add32(rol32(T, SL[j]), el);
      al = el;
      el = dl;
      dl = rol32(cl, 10);
      cl = bl;
      bl = T;
      T = add32(ar, f(79 - j, br, cr, dr), W[RR[j]], KR[Math.floor(j / 16)]);
      T = add32(rol32(T, SR[j]), er);
      ar = er;
      er = dr;
      dr = rol32(cr, 10);
      cr = br;
      br = T;
    }
    const T = add32(h1, cl, dr);
    h1 = add32(h2, dl, er);
    h2 = add32(h3, el, ar);
    h3 = add32(h4, al, br);
    h4 = add32(h0, bl, cr);
    h0 = T;
  }
  const result = new Uint8Array(20),
    rv = new DataView(result.buffer);
  rv.setUint32(0, h0, true);
  rv.setUint32(4, h1, true);
  rv.setUint32(8, h2, true);
  rv.setUint32(12, h3, true);
  rv.setUint32(16, h4, true);
  return result;
}

async function hash160(data) {
  return ripemd160(await sha256(data));
}
async function hmacSha512(key, data) {
  const k = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-512" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}
async function pbkdf2(password, salt, iterations, keyLen) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: enc.encode(salt),
      iterations,
      hash: "SHA-512",
    },
    baseKey,
    keyLen * 8,
  );
  return new Uint8Array(bits);
}

function modP(n) {
  return ((n % P) + P) % P;
}
function pointAdd(pt1, pt2) {
  if (pt1 === null) return pt2;
  if (pt2 === null) return pt1;
  const [px, py] = pt1,
    [qx, qy] = pt2;
  if (px === qx) {
    if (py !== qy) return null;
    const m = modP(3n * px * px * modInverse(2n * py, P));
    const rx = modP(m * m - 2n * px);
    return [rx, modP(m * (px - rx) - py)];
  }
  const m = modP((qy - py) * modInverse(qx - px, P));
  const rx = modP(m * m - px - qx);
  return [rx, modP(m * (px - rx) - py)];
}
function modInverse(a, m) {
  a = ((a % m) + m) % m;
  if (a === 0n) throw new Error("modInverse: zero is not invertible");
  let [old_r, r] = [a, m],
    [old_s, s] = [1n, 0n];
  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }
  return ((old_s % m) + m) % m;
}
function pointMul(k, pt) {
  let R = null,
    Q = pt;
  while (k > 0n) {
    if (k & 1n) R = pointAdd(R, Q);
    Q = pointAdd(Q, Q);
    k >>= 1n;
  }
  if (R === null) throw new Error("pointMul: point at infinity");
  return R;
}
function privateKeyToPublicKey(privKey, compressed = true) {
  const G = [Gx, Gy];
  if (privKey < 1n || privKey >= N) throw new Error("private key out of range");
  const [x, y] = pointMul(privKey, G);
  if (!compressed)
    return concatBytes(
      new Uint8Array([0x04]),
      bigIntToBytes32(x),
      bigIntToBytes32(y),
    );
  const prefix = (y & 1n) === 0n ? 0x02 : 0x03;
  return concatBytes(new Uint8Array([prefix]), bigIntToBytes32(x));
}

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58Encode(bytes) {
  let num = bytesToBigInt(bytes),
    result = "";
  while (num > 0n) {
    result = BASE58[Number(num % 58n)] + result;
    num = num / 58n;
  }
  for (const b of bytes) {
    if (b === 0) result = "1" + result;
    else break;
  }
  return result;
}
async function base58Check(payload) {
  const checksum = (await sha256d(payload)).slice(0, 4);
  return base58Encode(concatBytes(payload, checksum));
}

function base58Decode(str) {
  let num = 0n;
  for (const ch of str) {
    const idx = BASE58.indexOf(ch);
    if (idx < 0) throw new Error("invalid base58 character: " + ch);
    num = num * 58n + BigInt(idx);
  }
  const hexStr = num.toString(16);
  const paddedHex = (hexStr.length % 2 ? "0" : "") + hexStr;
  const bigintBytes = num === 0n ? new Uint8Array(0) : hexToBytes(paddedHex);
  let leadingZeros = 0;
  for (const ch of str) {
    if (ch === "1") leadingZeros++;
    else break;
  }
  const result = new Uint8Array(leadingZeros + bigintBytes.length);
  result.set(bigintBytes, leadingZeros);
  return result;
}

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GENERATOR = [
  0x3b6a57b2n,
  0x26508e6dn,
  0x1ea119fan,
  0x3d4233ddn,
  0x2a1462b3n,
];
function bech32Polymod(values) {
  let chk = 1n;
  for (const v of values) {
    const top = chk >> 25n;
    chk = ((chk & 0x1ffffffn) << 5n) ^ BigInt(v);
    for (let i = 0; i < 5; i++) {
      if ((top >> BigInt(i)) & 1n) chk ^= BECH32_GENERATOR[i];
    }
  }
  return chk;
}
function bech32HrpExpand(hrp) {
  const r = [];
  for (const c of hrp) r.push(c.charCodeAt(0) >> 5);
  r.push(0);
  for (const c of hrp) r.push(c.charCodeAt(0) & 31);
  return r;
}

function convertbits(data, frombits, tobits, pad = true) {
  let acc = 0,
    bits = 0;
  const result = [],
    maxv = (1 << tobits) - 1;
  for (const value of data) {
    if (value < 0 || value >> frombits !== 0) return null;
    acc = (acc << frombits) | value;
    bits += frombits;
    while (bits >= tobits) {
      bits -= tobits;
      result.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) result.push((acc << (tobits - bits)) & maxv);
  } else if (bits >= frombits || (acc << (tobits - bits)) & maxv) {
    return null;
  }
  return result;
}

function bech32Encode(hrp, data) {
  const combined = [...bech32HrpExpand(hrp), ...data];
  const checksum = bech32Polymod([...combined, 0, 0, 0, 0, 0, 0]) ^ 1n;
  let result = hrp + "1";
  for (const d of data) result += BECH32_CHARSET[d];
  for (let p = 0; p < 6; p++)
    result += BECH32_CHARSET[Number((checksum >> BigInt(5 * (5 - p))) & 31n)];
  return result;
}
const BECH32M_CONST = 0x2bc830a3n;
function bech32mEncode(hrp, data) {
  const combined = [...bech32HrpExpand(hrp), ...data];
  const checksum =
    bech32Polymod([...combined, 0, 0, 0, 0, 0, 0]) ^ BECH32M_CONST;
  let result = hrp + "1";
  for (const d of data) result += BECH32_CHARSET[d];
  for (let p = 0; p < 6; p++)
    result += BECH32_CHARSET[Number((checksum >> BigInt(5 * (5 - p))) & 31n)];
  return result;
}

async function pubKeyToLegacy(pubKey) {
  const h160 = await hash160(pubKey);
  return base58Check(concatBytes(new Uint8Array([0x00]), h160));
}
async function pubKeyToSegwit(pubKey) {
  const h160 = await hash160(pubKey);
  const redeemScript = concatBytes(new Uint8Array([0x00, 0x14]), h160);
  const scriptHash = await hash160(redeemScript);
  return base58Check(concatBytes(new Uint8Array([0x05]), scriptHash));
}
async function pubKeyToNativeSegwit(pubKey) {
  const h160 = await hash160(pubKey);
  return bech32Encode("bc", [0, ...convertbits(h160, 8, 5)]);
}
function modPow(base, exp, mod) {
  let r = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp & 1n) r = (r * base) % mod;
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return r;
}

async function pubKeyToTaproot(pubKey) {
  if (pubKey.length !== 33) throw new Error("pubkey must be 33 bytes");
  if (pubKey[0] !== 0x02 && pubKey[0] !== 0x03) {
    throw new Error("pubkey must be compressed (02/03 prefix)");
  }

  const xOnly = pubKey.slice(1);
  const x = bytesToBigInt(xOnly);

  const x3 = (x * x * x) % P;
  const y_sq = (x3 + 7n) % P;

  let y = modPow(y_sq, (P + 1n) / 4n, P);
  if ((y & 1n) === 1n) y = P - y;
  const internalPoint = [x, y];

  const tag = new TextEncoder().encode("TapTweak");
  const tagHash = await sha256(tag);
  const tweakInput = concatBytes(tagHash, tagHash, xOnly);
  const tweak = await sha256(tweakInput);
  const t = bytesToBigInt(tweak);
  if (t >= N) throw new Error("taproot tweak out of range");

  const G = [Gx, Gy];
  const tweakPoint = pointMul(t, G);
  const outputPoint = pointAdd(internalPoint, tweakPoint);

  if (outputPoint === null) {
    throw new Error("tweak produced point at infinity - astronomically rare");
  }

  const outputKey = bigIntToBytes32(outputPoint[0]);

  const words = [1, ...convertbits(outputKey, 8, 5)];
  return bech32mEncode("bc", words);
}

async function privateKeyToWIF(privKey, compressed = true) {
  const keyBytes = bigIntToBytes32(privKey);
  const suffix = compressed ? new Uint8Array([0x01]) : new Uint8Array([]);
  return base58Check(concatBytes(new Uint8Array([0x80]), keyBytes, suffix));
}

async function generateMnemonic(strength = 128, extraEntropy = null) {
  if (![128, 160, 192, 224, 256].includes(strength))
    throw new Error("invalid strength");
  const csprng = crypto.getRandomValues(new Uint8Array(strength / 8));
  if (!extraEntropy || extraEntropy.length === 0)
    return entropyToMnemonic(csprng);
  const tsBuf = new Uint8Array(8);
  new DataView(tsBuf.buffer).setFloat64(0, performance.now(), false);
  const combined = concatBytes(csprng, extraEntropy, tsBuf);
  const mixed = new Uint8Array(await crypto.subtle.digest("SHA-256", combined));
  return entropyToMnemonic(mixed.slice(0, strength / 8));
}
async function entropyToMnemonic(entropy) {
  const checksum = await sha256(entropy);
  const bits = Array.from(entropy)
    .map((b) => b.toString(2).padStart(8, "0"))
    .join("");
  const checksumBits = checksum[0]
    .toString(2)
    .padStart(8, "0")
    .slice(0, entropy.length / 4);
  const allBits = bits + checksumBits;
  const words = [];
  for (let i = 0; i < allBits.length; i += 11)
    words.push(WORDLIST[parseInt(allBits.slice(i, i + 11), 2)]);
  return words.join(" ");
}
async function mnemonicToSeed(mnemonic, passphrase = "") {
  return pbkdf2(
    mnemonic.normalize("NFKD"),
    "mnemonic" + passphrase.normalize("NFKD"),
    2048,
    64,
  );
}
async function validateMnemonic(mnemonic) {
  try {
    const words = mnemonic.trim().toLowerCase().split(/\s+/);
    if (![12, 15, 18, 21, 24].includes(words.length)) return false;
    for (const word of words) if (!WORDLIST.includes(word)) return false;
    const bits = words
      .map((w) => WORDLIST.indexOf(w).toString(2).padStart(11, "0"))
      .join("");
    const dividerIndex = Math.floor(bits.length / 33) * 32;
    const entropyBits = bits.slice(0, dividerIndex);
    const checksumBits = bits.slice(dividerIndex);
    const entropyBytes = new Uint8Array(
      entropyBits.match(/.{8}/g).map((b) => parseInt(b, 2)),
    );
    const hash = await sha256(entropyBytes);
    const hashBits = Array.from(hash)
      .map((b) => b.toString(2).padStart(8, "0"))
      .join("");
    return hashBits.slice(0, checksumBits.length) === checksumBits;
  } catch {
    return false;
  }
}

async function deriveChild(parentKey, parentChainCode, index) {
  let data;
  const indexBytes = new Uint8Array(4);
  new DataView(indexBytes.buffer).setUint32(0, index, false);
  if (index >= 0x80000000) {
    data = concatBytes(new Uint8Array([0x00]), parentKey, indexBytes);
  } else {
    data = concatBytes(
      privateKeyToPublicKey(bytesToBigInt(parentKey)),
      indexBytes,
    );
  }
  const I = await hmacSha512(parentChainCode, data);
  const IL = I.slice(0, 32),
    IR = I.slice(32);
  const ILint = bytesToBigInt(IL);
  if (ILint >= N) throw new Error("BIP32: IL>=N (astronomically rare)");
  const childKey = (ILint + bytesToBigInt(parentKey)) % N;
  if (childKey === 0n)
    throw new Error("BIP32: child key is zero (astronomically rare)");
  return { key: bigIntToBytes32(childKey), chainCode: IR };
}

async function derivePath(seed, path) {
  const I = await hmacSha512(new TextEncoder().encode("Bitcoin seed"), seed);
  let key = I.slice(0, 32),
    chainCode = I.slice(32);
  {
    const il0 = bytesToBigInt(key);
    if (il0 === 0n || il0 >= N) throw new Error("invalid master key");
  }
  for (const index of parsePath(path)) {
    const child = await deriveChild(key, chainCode, index);
    key = child.key;
    chainCode = child.chainCode;
  }
  return { key, chainCode };
}

const WALLET_TYPES = {
  LEGACY: {
    name: "Legacy (P2PKH)",
    prefix: "1",
    path: "m/44'/0'/0'/0/0",
    color: "#f7931a",
  },
  SEGWIT: {
    name: "SegWit (P2SH)",
    prefix: "3",
    path: "m/49'/0'/0'/0/0",
    color: "#00d4aa",
  },
  NATIVE_SEGWIT: {
    name: "Native SegWit (Bech32)",
    prefix: "bc1q",
    path: "m/84'/0'/0'/0/0",
    color: "#7c3aed",
  },
  TAPROOT: {
    name: "Taproot (P2TR)",
    prefix: "bc1p",
    path: "m/86'/0'/0'/0/0",
    color: "#f97316",
  },
};

async function getFingerprint(pubKeyBytes) {
  const h160 = await hash160(pubKeyBytes);
  return h160.slice(0, 4);
}

async function serializeExtendedKey(
  version,
  depth,
  parentFingerprint,
  childNumber,
  chainCode,
  keyData,
) {
  const versionBytes = new Uint8Array([
    (version >>> 24) & 0xff,
    (version >>> 16) & 0xff,
    (version >>> 8) & 0xff,
    version & 0xff,
  ]);

  const childBytes = new Uint8Array([
    (childNumber >>> 24) & 0xff,
    (childNumber >>> 16) & 0xff,
    (childNumber >>> 8) & 0xff,
    childNumber & 0xff,
  ]);

  const payload = concatBytes(
    new Uint8Array([depth]),
    parentFingerprint,
    childBytes,
    chainCode,
    keyData,
  );

  return await base58Check(concatBytes(versionBytes, payload));
}

async function deriveBIP32Node(seed, path) {
  const I = await hmacSha512(new TextEncoder().encode("Bitcoin seed"), seed);

  let key = I.slice(0, 32);
  {
    const il0 = bytesToBigInt(key);
    if (il0 === 0n || il0 >= N) throw new Error("invalid master key");
  }
  let chainCode = I.slice(32);
  let depth = 0;
  let parentFingerprint = new Uint8Array(4);
  let childNumber = 0;

  for (const index of parsePath(path)) {
    const parentPub = privateKeyToPublicKey(bytesToBigInt(key), true);
    const fp = await getFingerprint(parentPub);

    const child = await deriveChild(key, chainCode, index);

    parentFingerprint = fp;
    key = child.key;
    chainCode = child.chainCode;
    depth += 1;
    childNumber = index;
  }

  const privKeyBigInt = bytesToBigInt(key);
  const publicKey = privateKeyToPublicKey(privKeyBigInt, true);

  return {
    privateKey: key,
    publicKey,
    chainCode,
    depth,
    parentFingerprint,
    childNumber,
  };
}

async function getMasterFingerprint(seed) {
  const I = await hmacSha512(new TextEncoder().encode("Bitcoin seed"), seed);
  const masterPriv = I.slice(0, 32);
  const masterPub = privateKeyToPublicKey(bytesToBigInt(masterPriv), true);
  return await getFingerprint(masterPub);
}

async function getMasterSeedHex(seed) {
  return bytesToHex(seed);
}

async function getAccountExtendedPublicInfo(
  seed,
  walletType,
  accountIndex = 0,
) {
  const purposeMap = {
    LEGACY: "44'",
    SEGWIT: "49'",
    NATIVE_SEGWIT: "84'",
    TAPROOT: "86'",
  };

  const purpose = purposeMap[walletType] || "44'";
  const accountPath = `m/${purpose}/0'/${accountIndex}'`;

  const node = await deriveBIP32Node(seed, accountPath);

  const versionType =
    walletType === "NATIVE_SEGWIT"
      ? "zpub"
      : walletType === "SEGWIT"
        ? "ypub"
        : "xpub";

  const version = EXT_PUB_VERSIONS[versionType];

  const accountXpub = await serializeExtendedKey(
    version,
    node.depth,
    node.parentFingerprint,
    node.childNumber,
    node.chainCode,
    node.publicKey,
  );

  const masterFp = await getMasterFingerprint(seed);

  return {
    masterSeedHex: bytesToHex(seed),
    masterFingerprint: bytesToHex(masterFp),
    accountPath,
    accountExtendedPublicKey: accountXpub,
    accountExtendedPublicKeyType: versionType,
  };
}

async function generateWalletFromMnemonic(
  mnemonic,
  passphrase = "",
  walletType = "LEGACY",
  accountIndex = 0,
  addressIndex = 0,
) {
  const seed = await mnemonicToSeed(mnemonic, passphrase);

  const hdInfo = await getAccountExtendedPublicInfo(
    seed,
    walletType,
    accountIndex,
  );
  const masterKeys = await getMasterExtendedKeys(seed);

  const purpose =
    walletType === "LEGACY"
      ? "44'"
      : walletType === "SEGWIT"
        ? "49'"
        : walletType === "TAPROOT"
          ? "86'"
          : "84'";

  const path = `m/${purpose}/0'/${accountIndex}'/0/${addressIndex}`;

  const { key } = await derivePath(seed, path);
  const privKeyBigInt = bytesToBigInt(key);
  const pubKey = privateKeyToPublicKey(privKeyBigInt);

  let address;
  if (walletType === "LEGACY") address = await pubKeyToLegacy(pubKey);
  else if (walletType === "SEGWIT") address = await pubKeyToSegwit(pubKey);
  else if (walletType === "TAPROOT") address = await pubKeyToTaproot(pubKey);
  else address = await pubKeyToNativeSegwit(pubKey);

  return {
    mnemonic,
    passphrase: passphrase ? "(custom passphrase set)" : "",
    path,
    privateKeyHex: bytesToHex(key),
    privateKeyWIF: await privateKeyToWIF(privKeyBigInt, true),
    publicKeyHex: bytesToHex(pubKey),
    address: await address,
    walletType,
    typeName: WALLET_TYPES[walletType].name,

    masterSeedHex: hdInfo.masterSeedHex,
    masterFingerprint: hdInfo.masterFingerprint,
    accountExtendedPublicKey: hdInfo.accountExtendedPublicKey,
    accountExtendedPublicKeyType: hdInfo.accountExtendedPublicKeyType,
    accountPath: hdInfo.accountPath,
    masterXprv: masterKeys.masterXprv,
    masterXpub: masterKeys.masterXpub,
  };
}

async function generateRandomWallet(
  walletType = "LEGACY",
  wordCount = 12,
  passphrase = "",
  extraEntropy = null,
) {
  const mnemonic = await generateMnemonic(
    wordCount === 24 ? 256 : 128,
    extraEntropy,
  );
  return generateWalletFromMnemonic(mnemonic, passphrase, walletType);
}

async function deriveMultipleAddresses(
  mnemonic,
  passphrase = "",
  walletType = "LEGACY",
  count = 5,
  branch = 0,
  accountIndex = 0,
  customPath = null,
  startIndex = 0,
) {
  const seed = await mnemonicToSeed(mnemonic, passphrase);
  const purpose =
    walletType === "LEGACY"
      ? "44'"
      : walletType === "SEGWIT"
        ? "49'"
        : walletType === "TAPROOT"
          ? "86'"
          : "84'";
  const addresses = [];
  let effStart = startIndex;
  if (customPath && customPath.trim() && startIndex === 0) {
    const cpx = customPath.trim();
    const mt = cpx.match(/\/(\d+)$/);
    if (mt && parsePath(cpx).length >= 5) effStart = parseInt(mt[1], 10);
  }
  for (let i = 0; i < count; i++) {
    const addrIndex = effStart + i;
    let path;
    if (customPath && customPath.trim()) {
      const cp = customPath.trim();
      const nIdx = parsePath(cp).length;
      const basePath =
        nIdx >= 5 && !/['h]$/.test(cp) ? cp.replace(/\/\d+$/, "") : cp;
      if (parsePath(basePath).length < 4)
        throw new Error(
          "Custom path too short, expected m/purpose'/coin'/account'/branch",
        );
      path = basePath + `/${addrIndex}`;
    } else {
      path = `m/${purpose}/0'/${accountIndex}'/${branch}/${addrIndex}`;
    }
    const { key } = await derivePath(seed, path);
    const privKeyBigInt = bytesToBigInt(key);
    const pubKey = privateKeyToPublicKey(privKeyBigInt);
    let address;
    if (walletType === "LEGACY") address = await pubKeyToLegacy(pubKey);
    else if (walletType === "SEGWIT") address = await pubKeyToSegwit(pubKey);
    else if (walletType === "TAPROOT") address = await pubKeyToTaproot(pubKey);
    else address = await pubKeyToNativeSegwit(pubKey);
    addresses.push({
      index: addrIndex,
      path,
      address: await address,
      privateKeyWIF: await privateKeyToWIF(privKeyBigInt, true),
    });
  }
  return addresses;
}

async function validateRoundTrip(wallet) {
  const errors = [];
  try {
    const decoded = base58Decode(wallet.privateKeyWIF);

    if (decoded.length !== 37 && decoded.length !== 38) {
      errors.push(
        `WIF decoded to unexpected length: ${decoded.length} bytes (expected 37 or 38)`,
      );
      return { valid: false, errors };
    }
    if (decoded[0] !== 0x80) {
      errors.push(
        "WIF version byte invalid (expected 0x80, got 0x" +
          decoded[0].toString(16) +
          ")",
      );
      return { valid: false, errors };
    }
    const isCompressed = decoded.length === 38;
    if (isCompressed && decoded[33] !== 0x01) {
      errors.push(
        "WIF compression flag byte invalid (expected 0x01, got 0x" +
          decoded[33].toString(16) +
          ")",
      );
      return { valid: false, errors };
    }
    const payload = decoded.slice(0, decoded.length - 4);
    const storedCS = decoded.slice(-4);
    const computedCS = (await sha256d(payload)).slice(0, 4);
    for (let i = 0; i < 4; i++) {
      if (storedCS[i] !== computedCS[i]) {
        errors.push("WIF checksum mismatch - key may be corrupted");
        return { valid: false, errors };
      }
    }
    const keyBytes = decoded.slice(1, 33);
    const privKeyBigInt = bytesToBigInt(keyBytes);
    if (privKeyBigInt === 0n || privKeyBigInt >= N) {
      errors.push("decoded private key is outside valid secp256k1 range");
      return { valid: false, errors };
    }
    const pubKey = privateKeyToPublicKey(privKeyBigInt);
    let rederived;
    if (wallet.walletType === "LEGACY")
      rederived = await pubKeyToLegacy(pubKey);
    else if (wallet.walletType === "SEGWIT")
      rederived = await pubKeyToSegwit(pubKey);
    else if (wallet.walletType === "TAPROOT")
      rederived = await pubKeyToTaproot(pubKey);
    else rederived = await pubKeyToNativeSegwit(pubKey);
    if (rederived !== wallet.address) {
      errors.push("ADDRESS MISMATCH - derivation inconsistency detected");
      errors.push(`  stored:    ${wallet.address}`);
      errors.push(`  rederived: ${rederived}`);
    }
  } catch (e) {
    errors.push("round-trip validation threw: " + e.message);
  }
  const prefixOk =
    (wallet.walletType === "LEGACY" && wallet.address.startsWith("1")) ||
    (wallet.walletType === "SEGWIT" && wallet.address.startsWith("3")) ||
    (wallet.walletType === "NATIVE_SEGWIT" &&
      wallet.address.startsWith("bc1q")) ||
    (wallet.walletType === "TAPROOT" && wallet.address.startsWith("bc1p"));
  if (!prefixOk) errors.push("address prefix does not match wallet type");
  if (wallet.mnemonic && !(await validateMnemonic(wallet.mnemonic)))
    errors.push("mnemonic BIP39 checksum invalid");
  if (wallet.privateKeyWIF.length < 51 || wallet.privateKeyWIF.length > 53)
    errors.push(`WIF length suspicious: ${wallet.privateKeyWIF.length} chars`);
  return { valid: errors.length === 0, errors };
}

function secureWipe(obj) {
  if (typeof obj !== "object" || obj === null) return;
  const zeros = "0".repeat(64);
  for (const key in obj) {
    const v = obj[key];
    if (typeof v === "string")
      obj[key] = zeros.repeat(Math.ceil(v.length / 64)).slice(0, v.length);
    else if (v instanceof Uint8Array || v instanceof Uint32Array) v.fill(0);
    else if (typeof v === "bigint") obj[key] = 0n;
    else if (Array.isArray(v)) {
      v.forEach((item) => secureWipe(item));
      v.length = 0;
    }
  }
  for (const key in obj) obj[key] = null;
  try {
    if (typeof window !== "undefined" && typeof window.gc === "function")
      window.gc();
  } catch (_) {}
}
function secureWipeAll(walletsArray) {
  if (Array.isArray(walletsArray)) {
    walletsArray.forEach((w) => secureWipe(w));
    walletsArray.length = 0;
  }
  const sensitive = [
    "results-area",
    "print-area",
    "verify-mnemonic",
    "dice-input",
    "passphrase",
    "passphrase-confirm",
    "import-passphrase",
    "hd-passphrase",
    "string-input",
    "insp-words",
    "insp-hex",
    "kc-hex-in",
    "kc-wif-in",
    "pkv-hex",
    "pkv-decimal",
    "hd-custom-path",
    "bip85-results",
    "insp-hex-out",
    "insp-words-out",
    "kc-hex-out",
    "kc-wif-out",
    "recipe-string",
    "recipe-pass",
    "recipe-out",
    "recipe-in",
    "vp-in",
    "vp-out",
  ];
  document.querySelectorAll(".qr-popover-open").forEach((n) => n.remove());
  sensitive.forEach((id) => {
    if (typeof document === "undefined") return;
    const el = document.getElementById(id);
    if (!el) return;
    if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") el.value = "";
    else el.innerHTML = "";
  });
  const ppConfirmWrapEl = document.getElementById("passphrase-confirm-wrap");
  if (ppConfirmWrapEl) ppConfirmWrapEl.style.display = "none";
  const ppMatchMsgEl = document.getElementById("passphrase-match-msg");
  if (ppMatchMsgEl) ppMatchMsgEl.textContent = "";
}

function bech32Verify(addr) {
  if (!addr.startsWith("bc1q")) return false;
  const hrp = addr.slice(0, 2);
  const dataPart = addr.slice(3);
  const values = Array.from(dataPart).map((ch) => BECH32_CHARSET.indexOf(ch));
  if (values.some((v) => v === -1)) return false;
  const data = values.slice(0, -6);
  const checksum = values.slice(-6);
  const combined = [...bech32HrpExpand(hrp), ...data];
  const expected = bech32Polymod([...combined, 0, 0, 0, 0, 0, 0]) ^ 1n;
  let expArr = [];
  for (let i = 0; i < 6; i++)
    expArr.push(Number((expected >> BigInt(5 * (5 - i))) & 31n));
  if (!checksum.every((c, i) => c === expArr[i])) return false;
  const ver = data[0];
  if (ver !== 0) return false;
  const program = convertbits(data.slice(1), 5, 8, false);
  if (program === null) return false;
  if (program.length !== 20 && program.length !== 32) return false;
  return true;
}

function bech32mVerify(addr) {
  if (!addr.startsWith("bc1p")) return false;
  const hrp = addr.slice(0, 2);
  const dataPart = addr.slice(3);
  const values = Array.from(dataPart).map((ch) => BECH32_CHARSET.indexOf(ch));
  if (values.some((v) => v === -1)) return false;
  const data = values.slice(0, -6);
  const checksum = values.slice(-6);
  const combined = [...bech32HrpExpand(hrp), ...data];
  const expected =
    bech32Polymod([...combined, 0, 0, 0, 0, 0, 0]) ^ BECH32M_CONST;
  let expArr = [];
  for (let i = 0; i < 6; i++)
    expArr.push(Number((expected >> BigInt(5 * (5 - i))) & 31n));
  if (!checksum.every((c, i) => c === expArr[i])) return false;
  const ver = data[0];
  if (ver !== 1) return false;
  const program = convertbits(data.slice(1), 5, 8, false);
  if (program === null) return false;
  if (program.length !== 32) return false;
  return true;
}

async function getMasterExtendedKeys(seed) {
  const node = await deriveBIP32Node(seed, "m");

  const masterXprv = await serializeExtendedKey(
    EXT_PRIV_VERSIONS.xprv,
    node.depth,
    node.parentFingerprint,
    node.childNumber,
    node.chainCode,
    concatBytes(new Uint8Array([0x00]), node.privateKey),
  );

  const masterXpub = await serializeExtendedKey(
    EXT_PUB_VERSIONS.xpub,
    node.depth,
    node.parentFingerprint,
    node.childNumber,
    node.chainCode,
    node.publicKey,
  );

  return { masterXprv, masterXpub };
}

async function validateBitcoinAddress(addr) {
  try {
    addr = addr.trim();
    if (addr.startsWith("BC1") && addr === addr.toUpperCase())
      addr = addr.toLowerCase();
    const decoded =
      addr[0] === "1" || addr[0] === "3" ? base58Decode(addr) : null;

    if (addr[0] === "1") {
      if (decoded.length !== 25)
        return { valid: false, reason: "wrong length" };
      if (decoded[0] !== 0x00)
        return { valid: false, reason: "invalid version byte" };
      const payload = decoded.slice(0, 21);
      const checksum = decoded.slice(21);
      const computed = (await sha256d(payload)).slice(0, 4);
      const checksumOk = checksum.every((b, i) => b === computed[i]);
      if (!checksumOk) return { valid: false, reason: "checksum mismatch" };
      return {
        valid: true,
        type: "Legacy P2PKH",
        note: "Base58Check passed",
      };
    } else if (addr[0] === "3") {
      if (decoded.length !== 25)
        return { valid: false, reason: "wrong length" };
      if (decoded[0] !== 0x05)
        return { valid: false, reason: "invalid version byte" };
      const payload = decoded.slice(0, 21);
      const checksum = decoded.slice(21);
      const computed = (await sha256d(payload)).slice(0, 4);
      const checksumOk = checksum.every((b, i) => b === computed[i]);
      if (!checksumOk) return { valid: false, reason: "checksum mismatch" };
      return {
        valid: true,
        type: "SegWit P2SH",
        note: "Base58Check passed",
      };
    } else if (addr.startsWith("bc1q")) {
      if (bech32Verify(addr)) {
        return {
          valid: true,
          type: "Native SegWit (Bech32)",
          note: "Bech32 checksum ok",
        };
      }
      return { valid: false, reason: "invalid Bech32 address" };
    } else if (addr.startsWith("bc1p")) {
      if (bech32mVerify(addr)) {
        return {
          valid: true,
          type: "Taproot (Bech32m)",
          note: "Bech32m checksum ok",
        };
      }
      return { valid: false, reason: "invalid Bech32m address" };
    } else {
      return { valid: false, reason: "unknown address type" };
    }
  } catch (e) {
    return { valid: false, reason: e.message };
  }
}

function diceToEntropyLegacy(diceString) {
  const rolls = diceString
    .trim()
    .split(/[\s,;.|\-]+/)
    .map(Number)
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 6);
  if (rolls.length < 99)
    throw new Error(
      `need at least 99 dice rolls for 128-bit security, got ${rolls.length}.`,
    );
  let n = 0n;
  for (const r of rolls) n = n * 6n + BigInt(r - 1);
  const bytes = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    bytes[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return bytes;
}
function validateDiceInput(diceString) {
  const rolls = diceString
    .trim()
    .split(/[\s,;.|\-]+/)
    .map(Number)
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 6);
  return {
    count: rolls.length,
    valid: rolls.length >= 99,
    entropyBits: Math.floor(rolls.length * Math.log2(6)),
  };
}

async function diceToEntropyV2(diceString) {
  const rolls = diceString
    .trim()
    .split(/[\s,;.|\-]+/)
    .map(Number)
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 6);
  if (rolls.length < 99)
    throw new Error(
      `need at least 99 dice rolls for 128-bit security, got ${rolls.length}.`,
    );
  return new Uint8Array(
    await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(rolls.join("")),
    ),
  );
}

async function generateMnemonicWithDice(
  diceString,
  wordCount = 12,
  walletIndex = 0,
  deterministic = false,
  ver = "v2",
) {
  if (ver !== "v1" && ver !== "v2")
    throw new Error("unknown dice version: " + ver);
  const strength = wordCount === 24 ? 32 : 16;
  const dice =
    ver === "v1"
      ? diceToEntropyLegacy(diceString)
      : await diceToEntropyV2(diceString);
  const indexBuf = new Uint8Array(4);
  new DataView(indexBuf.buffer).setUint32(0, walletIndex, false);
  let combined,
    csrng = null;
  if (deterministic) {
    combined = new Uint8Array(strength + 1 + 4);
    combined.set(dice.slice(0, strength), 0);
    combined[strength] = 0x00;
    combined.set(indexBuf, strength + 1);
  } else {
    csrng = crypto.getRandomValues(new Uint8Array(strength));
    combined = new Uint8Array(strength + strength + 4);
    combined.set(csrng, 0);
    combined.set(dice.slice(0, strength), strength);
    combined.set(indexBuf, strength * 2);
  }
  const mixed = new Uint8Array(await crypto.subtle.digest("SHA-256", combined));
  const out = await entropyToMnemonic(mixed.slice(0, strength));
  dice.fill(0);
  combined.fill(0);
  mixed.fill(0);
  if (csrng) csrng.fill(0);
  return out;
}

async function generateMnemonicFromString(inputString, wordCount = 24) {
  if (!inputString || inputString.length === 0)
    throw new Error("input string cannot be empty");
  const strength = wordCount === 24 ? 32 : 16;
  const encoded = new TextEncoder().encode(inputString);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", encoded));
  return entropyToMnemonic(hash.slice(0, strength));
}

const STRING_V2_ITERS = 1000000;
async function deriveStringMnemonic(
  ver,
  str,
  i,
  wordCount,
  iterations = STRING_V2_ITERS,
) {
  if (ver === "v1")
    return generateMnemonicFromString(stringModeInputV1(str, i), wordCount);
  if (ver === "v2")
    return generateMnemonicFromStringV2(str, wordCount, i, iterations);
  throw new Error("unknown string-mode version: " + ver);
}
function stringModeInputV1(str, i) {
  const idxBuf = new Uint8Array(4);
  new DataView(idxBuf.buffer).setUint32(0, i, false);
  return str + "\x00" + String.fromCharCode(...idxBuf);
}
async function generateMnemonicFromStringV2(
  str,
  wordCount = 24,
  index = 0,
  iterations = STRING_V2_ITERS,
) {
  if (!str || str.length === 0) throw new Error("input string cannot be empty");
  const strength = wordCount === 24 ? 32 : 16;
  const raw = await pbkdf2(
    str.normalize("NFKD"),
    "airgap-predator/string-v2/" + index,
    iterations,
    32,
  );
  const m = await entropyToMnemonic(raw.slice(0, strength));
  raw.fill(0);
  return m;
}

async function getAccountExtendedPrivateInfo(
  seed,
  walletType,
  accountIndex = 0,
) {
  const purposeMap = {
    LEGACY: "44'",
    SEGWIT: "49'",
    NATIVE_SEGWIT: "84'",
    TAPROOT: "86'",
  };
  const purpose = purposeMap[walletType] || "44'";
  const accountPath = `m/${purpose}/0'/${accountIndex}'`;

  const node = await deriveBIP32Node(seed, accountPath);

  const versionType =
    walletType === "NATIVE_SEGWIT"
      ? "zprv"
      : walletType === "SEGWIT"
        ? "yprv"
        : "xprv";

  const version = EXT_PRIV_VERSIONS[versionType];

  const keyData = concatBytes(new Uint8Array([0x00]), node.privateKey);

  const accountXprv = await serializeExtendedKey(
    version,
    node.depth,
    node.parentFingerprint,
    node.childNumber,
    node.chainCode,
    keyData,
  );

  return { accountPath, accountExtendedPrivateKey: accountXprv };
}

async function decodeExtendedPublicKey(extPubStr) {
  const decoded = base58Decode(extPubStr.trim());
  if (decoded.length !== 82) {
    throw new Error("Invalid extended public key length");
  }

  const version =
    ((decoded[0] << 24) |
      (decoded[1] << 16) |
      (decoded[2] << 8) |
      decoded[3]) >>>
    0;
  const depth = decoded[4];
  const parentFingerprint = decoded.slice(5, 9);
  const childNumber =
    ((decoded[9] << 24) |
      (decoded[10] << 16) |
      (decoded[11] << 8) |
      decoded[12]) >>>
    0;
  const chainCode = decoded.slice(13, 45);
  const pubKey = decoded.slice(45, 78);

  const payload = decoded.slice(0, 78);
  const storedCS = decoded.slice(78, 82);
  const computedCS = (await sha256d(payload)).slice(0, 4);
  if (!storedCS.every((b, i) => b === computedCS[i])) {
    throw new Error("Extended public key checksum mismatch");
  }

  let type;
  if (version === EXT_PUB_VERSIONS.xpub) type = "xpub";
  else if (version === EXT_PUB_VERSIONS.ypub) type = "ypub";
  else if (version === EXT_PUB_VERSIONS.zpub) type = "zpub";
  else throw new Error("Unknown extended public key version");

  return {
    version,
    type,
    depth,
    parentFingerprint,
    childNumber,
    chainCode,
    pubKey,
  };
}

function recoverPointFromPubKey(pubKeyBytes) {
  if (
    pubKeyBytes.length !== 33 ||
    (pubKeyBytes[0] !== 0x02 && pubKeyBytes[0] !== 0x03)
  ) {
    throw new Error("Invalid compressed public key");
  }
  const x = bytesToBigInt(pubKeyBytes.slice(1));
  const ySq = (x * x * x + 7n) % P;
  const y = modPow(ySq, (P + 1n) / 4n, P);
  const isOdd = (y & 1n) === 1n;
  const expectedOdd = pubKeyBytes[0] === 0x03;
  return [x, isOdd === expectedOdd ? y : P - y];
}

async function deriveChildPublic(parentPub, parentChainCode, index) {
  if (index >= 0x80000000) {
    throw new Error("Cannot derive hardened child from extended public key");
  }

  const indexBytes = new Uint8Array([
    (index >>> 24) & 0xff,
    (index >>> 16) & 0xff,
    (index >>> 8) & 0xff,
    index & 0xff,
  ]);

  const data = concatBytes(parentPub, indexBytes);
  const I = await hmacSha512(parentChainCode, data);
  const IL = I.slice(0, 32);
  const IR = I.slice(32);
  const ILint = bytesToBigInt(IL);

  if (ILint >= N) {
    throw new Error("Invalid IL (greater than curve order)");
  }

  const parentPoint = recoverPointFromPubKey(parentPub);
  const G = [Gx, Gy];
  const childPoint = pointAdd(parentPoint, pointMul(ILint, G));

  if (childPoint === null) {
    throw new Error("Child point is at infinity (astronomically rare)");
  }

  const prefix = (childPoint[1] & 1n) === 0n ? 0x02 : 0x03;
  const childPub = concatBytes(
    new Uint8Array([prefix]),
    bigIntToBytes32(childPoint[0]),
  );

  return { pubKey: childPub, chainCode: IR };
}

async function derivePublicPath(extPubKey, pathSuffix) {
  let currentPub = extPubKey.pubKey;
  let currentChainCode = extPubKey.chainCode;

  const parts = pathSuffix.split("/").filter((p) => p !== "");
  for (const part of parts) {
    const index = parseInt(part, 10);
    if (isNaN(index) || index < 0 || index >= 0x80000000) {
      throw new Error(`Invalid non-hardened index in path: ${part}`);
    }
    const child = await deriveChildPublic(currentPub, currentChainCode, index);
    currentPub = child.pubKey;
    currentChainCode = child.chainCode;
  }

  return currentPub;
}

async function pubKeyToAddressByType(pubKey, walletType) {
  if (walletType === "LEGACY") return await pubKeyToLegacy(pubKey);
  else if (walletType === "SEGWIT") return await pubKeyToSegwit(pubKey);
  else if (walletType === "NATIVE_SEGWIT")
    return await pubKeyToNativeSegwit(pubKey);
  else if (walletType === "TAPROOT") return await pubKeyToTaproot(pubKey);
  else throw new Error("Unsupported wallet type");
}

function updateNetworkStatus() {
  const dot = document.getElementById("net-dot"),
    label = document.getElementById("net-label");
  const onlineAlert = document.getElementById("online-alert"),
    offlineAlert = document.getElementById("offline-ok-alert");

  if (!dot || !label || !onlineAlert || !offlineAlert) return;

  if (navigator.onLine) {
    dot.className = "status-dot online";
    label.textContent = "NETWORK INTERFACE DETECTED";
    label.style.color = "var(--red)";
    onlineAlert.classList.remove("hidden");
    offlineAlert.style.display = "none";
  } else {
    dot.className = "status-dot offline";
    label.textContent = "NO NETWORK INTERFACE DETECTED";
    label.style.color = "var(--green)";
    onlineAlert.classList.add("hidden");
    offlineAlert.style.display = "flex";
  }
  const chkOffline = document.getElementById("chk-offline");
  if (chkOffline) {
    const ok = !navigator.onLine;
    chkOffline.innerHTML = `<span class="chk-icon ${ok ? "text-green" : "text-red"}">${ok ? "✓" : "✗"}</span> Disconnected from internet`;
  }
}

async function bip85Derive(seed, path) {
  const node = await deriveBIP32Node(seed, path);
  const k = node.privateKey;

  const hmacKey = new TextEncoder().encode("bip-entropy-from-k");
  return await hmacSha512(hmacKey, k);
}

async function bip85Mnemonic(seed, index, wordCount, language = 0) {
  const path = `m/83696968'/39'/${language}'/${wordCount}'/${index}'`;

  const entropyBytes = await bip85Derive(seed, path);
  const needed = wordCount === 12 ? 16 : wordCount === 18 ? 24 : 32;
  return entropyToMnemonic(entropyBytes.slice(0, needed));
}

async function bip85RootXprv(seed, index) {
  const path = `m/83696968'/32'/${index}'`;

  const bytes = await bip85Derive(seed, path);

  const chainCode = bytes.slice(0, 32);
  const privateKey = bytes.slice(32, 64);
  const kInt = bytesToBigInt(privateKey);
  if (kInt < 1n || kInt >= N) throw new Error("BIP85 derived key out of range");

  return await serializeExtendedKey(
    EXT_PRIV_VERSIONS.xprv,
    0,
    new Uint8Array(4),
    0,
    chainCode,
    concatBytes(new Uint8Array([0x00]), privateKey),
  );
}

async function bip85RawEntropy(seed, index, bytes = 16) {
  const path = `m/83696968'/128169'/${bytes}'/${index}'`;

  const I = await bip85Derive(seed, path);
  return bytesToHex(I.slice(0, bytes));
}

if (IS_BROWSER) {
  window.addEventListener("online", updateNetworkStatus);
  window.addEventListener("offline", updateNetworkStatus);
  updateNetworkStatus();

  let entropyMode = "mouse",
    diceValid = false,
    diceDeterministic = false;

  function setEntropyMode(mode) {
    entropyMode = mode;
    ["mouse", "dice", "string"].forEach((m) => {
      document.getElementById("panel-" + m).classList.add("hidden");
      const btn = document.getElementById("mode-" + m);
      btn.style.background = "transparent";
      btn.style.color = "var(--text-dim)";
    });
    document.getElementById("panel-" + mode).classList.remove("hidden");
    const activeBtn = document.getElementById("mode-" + mode);
    activeBtn.style.background = "rgba(0,255,65,0.1)";
    activeBtn.style.color = "var(--green)";
    const st = document.getElementById("entropy-status");
    if (mode === "dice") updateDiceStats();
    else if (mode === "string") st.textContent = "🔑 STRING: DETERMINISTIC";
    else
      st.textContent = entropyReady
        ? "⚡ ENTROPY: COLLECTED"
        : "⚡ ENTROPY: READY";
  }

  ["mouse", "dice", "string"].forEach((m) => {
    document.getElementById("mode-" + m).addEventListener("click", () => {
      setEntropyMode(m);
      if (generatedWallets.length > 0) {
        generatedWallets.forEach((w) => secureWipe(w));
        generatedWallets.length = 0;
        document.getElementById("results-area").innerHTML = "";
        document.getElementById("print-area").innerHTML = "";
        document
          .querySelectorAll(".qr-popover-open")
          .forEach((p) => p.remove());
        document.getElementById("action-row").classList.add("hidden");
        document.getElementById("wipe-btn").classList.add("hidden");
        if (window.__unlockResults) window.__unlockResults();
        const note = document.getElementById("entropy-mode-change-note");
        if (note) {
          note.textContent =
            "entropy mode changed - previous results were cleared";
          note.style.display = "block";
        }
      }
    });
  });

  document.getElementById("dice-mode-mixed").addEventListener("click", () => {
    diceDeterministic = false;
    document.getElementById("dice-mode-mixed").style.background =
      "rgba(0,255,65,0.1)";
    document.getElementById("dice-mode-mixed").style.color = "var(--green)";
    document.getElementById("dice-mode-det").style.background = "transparent";
    document.getElementById("dice-mode-det").style.color = "var(--text-dim)";
    document.getElementById("dice-det-warning").classList.add("hidden");
    document.getElementById("dice-mode-desc").textContent =
      "Mixed: dice + CSPRNG - different wallet every run";
    updateDiceStats();
  });
  document.getElementById("dice-mode-det").addEventListener("click", () => {
    diceDeterministic = true;
    document.getElementById("dice-mode-det").style.background =
      "rgba(0,255,65,0.1)";
    document.getElementById("dice-mode-det").style.color = "var(--green)";
    document.getElementById("dice-mode-mixed").style.background = "transparent";
    document.getElementById("dice-mode-mixed").style.color = "var(--text-dim)";
    document.getElementById("dice-det-warning").classList.remove("hidden");
    document.getElementById("dice-mode-desc").textContent =
      "Deterministic: dice only - same rolls = same wallet always";
    document.getElementById("entropy-status").textContent =
      "🔒 DICE: DETERMINISTIC";
    updateDiceStats();
  });

  let stringVisible = false;
  document
    .getElementById("string-visibility-toggle")
    .addEventListener("click", () => {
      stringVisible = !stringVisible;
      document.getElementById("string-input").style.webkitTextSecurity =
        stringVisible ? "none" : "disc";
      document.getElementById("string-visibility-toggle").textContent =
        stringVisible ? "👁 HIDE" : "👁 SHOW";
    });
  document
    .getElementById("string-kdf-version")
    .addEventListener("change", (e) => {
      document.getElementById("string-ver-note").textContent =
        e.target.value === "v1"
          ? "WARNING v1 (legacy): bare SHA-256 of string + 5 extra bytes; brute-forceable and not reproducible by other tools. Use only to recover wallets made with v2.0."
          : 'v2 recipe: PBKDF2-HMAC-SHA512(NFKD(string), salt "airgap-predator/string-v2/<index>", 10^6 iterations, 32 bytes) -> first 16/32 bytes -> BIP39. Index starts at 0.';
    });
  document.getElementById("string-input").addEventListener("input", (e) => {
    const val = e.target.value,
      len = val.length;
    const byteLen = new TextEncoder().encode(val).length;
    const countEl = document.getElementById("string-char-count");
    if (countEl)
      countEl.textContent =
        byteLen === len ? `${len} chars` : `${len} chars · ${byteLen} bytes`;
    const byteCountEl = document.getElementById("string-byte-count");
    if (byteCountEl)
      byteCountEl.textContent =
        byteLen !== len
          ? `multi-byte chars (${byteLen} UTF-8 bytes hashed)`
          : "";
    const bar = document.getElementById("string-strength-bar"),
      lbl = document.getElementById("string-strength-label");
    const est = document.getElementById("string-entropy-estimate");
    const charsetSize = /[A-Z]/.test(val)
      ? /[0-9]/.test(val)
        ? /[^a-zA-Z0-9]/.test(val)
          ? 95
          : 62
        : 52
      : /[0-9]/.test(val)
        ? 36
        : 26;
    const estimatedBits = Math.floor(len * Math.log2(charsetSize));
    est.textContent = `~${estimatedBits} bits`;
    if (len === 0) {
      bar.style.width = "0%";
      bar.style.background = "var(--red)";
      lbl.textContent = "type your string above";
      lbl.style.color = "var(--text-muted)";
    } else if (len < 20) {
      bar.style.width = `${(len / 50) * 30}%`;
      bar.style.background = "var(--red)";
      lbl.textContent = `too short - dangerously weak (${len} chars)`;
      lbl.style.color = "var(--red)";
    } else if (len < 40) {
      bar.style.width = `${(len / 50) * 60}%`;
      bar.style.background = "var(--yellow)";
      lbl.textContent = `△ marginal - longer is safer (${len} chars)`;
      lbl.style.color = "var(--yellow)";
    } else if (len < 50) {
      bar.style.width = "80%";
      bar.style.background = "var(--yellow)";
      lbl.textContent = `△ getting better - aim for 50+ chars (${len} chars)`;
      lbl.style.color = "var(--yellow)";
    } else {
      bar.style.width = "100%";
      bar.style.background = "var(--green)";
      lbl.textContent = `✓ length acceptable - security depends entirely on unpredictability (${len} chars)`;
      lbl.style.color = "var(--green)";
    }
  });

  const bar = document.getElementById("entropy-bar"),
    entropyLabel = document.getElementById("entropy-label");
  let entropyCount = 0,
    entropyReady = false;
  const ENTROPY_TARGET = 100;
  let mouseEntropySamples = [];
  function onMouseMove(e) {
    if (entropyCount >= ENTROPY_TARGET) return;
    entropyCount++;
    mouseEntropySamples.push(
      ((e.clientX & 0xffff) << 16) | (e.clientY & 0xffff),
      (performance.now() * 1000) & 0xffffffff,
    );
    const pct = Math.min(100, (entropyCount / ENTROPY_TARGET) * 100);
    bar.style.width = pct + "%";
    if (entropyCount >= ENTROPY_TARGET) {
      entropyLabel.textContent = "✓ Entropy collected - ready to generate";
      entropyLabel.style.color = "var(--green)";
      document.getElementById("entropy-status").textContent =
        "⚡ ENTROPY: COLLECTED";
      document.removeEventListener("mousemove", onMouseMove);
      entropyReady = true;
    } else {
      entropyLabel.textContent = `Collecting... ${Math.round(pct)}% (move your mouse)`;
    }
  }
  document.addEventListener("mousemove", onMouseMove, { passive: true });
  setTimeout(() => {
    if (!entropyReady) {
      entropyReady = true;
      bar.style.width = "100%";
      entropyLabel.textContent =
        entropyCount === 0
          ? "No mouse movement detected - using CSPRNG only (still secure)"
          : "Entropy ready";
      entropyLabel.style.color =
        entropyCount === 0 ? "var(--yellow)" : "var(--green)";
    }
  }, 3000);

  const diceInput = document.getElementById("dice-input");
  function updateDiceStats() {
    const val = diceInput.value;
    const info = validateDiceInput(val);
    document.getElementById("dice-count").textContent = `Rolls: ${info.count}`;
    document.getElementById("dice-entropy-bits").textContent =
      `Entropy: ~${info.entropyBits} bits`;
    const statusEl = document.getElementById("dice-status");
    if (info.valid) {
      statusEl.textContent = diceDeterministic
        ? `✓ ${info.count} rolls - deterministic entropy ready`
        : "✓ Sufficient entropy";
      statusEl.style.color = "var(--green)";
      diceValid = true;
      document.getElementById("entropy-status").textContent = diceDeterministic
        ? "🔒 DICE: DETERMINISTIC"
        : "🎲 DICE: READY";
    } else {
      statusEl.textContent = `Need ${99 - info.count} more rolls`;
      statusEl.style.color = "var(--red)";
      diceValid = false;
      if (entropyMode === "dice")
        document.getElementById("entropy-status").textContent =
          "🎲 DICE: NOT READY";
    }
    const rolls = val
      .trim()
      .split(/[\s,;.|\-]+/)
      .map(Number)
      .filter((n) => n >= 1 && n <= 6);
    const dist = document.getElementById("dice-distribution");
    const counts = [0, 0, 0, 0, 0, 0];
    rolls.forEach((r) => counts[r - 1]++);
    const maxCount = Math.max(...counts, 1);
    dist.innerHTML = [1, 2, 3, 4, 5, 6]
      .map((face, i) => {
        const pct = Math.round((counts[i] / maxCount) * 100);
        const expected = rolls.length > 0 ? Math.round(rolls.length / 6) : 0;
        const bias =
          expected > 0 ? Math.abs(counts[i] - expected) / expected : 0;
        const barColor = bias > 0.3 ? "var(--yellow)" : "var(--green-dim)";
        return `<div style="text-align:center;"><div style="font-size:10px;color:var(--text-muted);margin-bottom:3px;">⚅${face}</div><div style="background:var(--bg3);border:1px solid var(--border);border-radius:2px;height:40px;position:relative;overflow:hidden;"><div style="position:absolute;bottom:0;width:100%;height:${pct}%;background:${barColor};transition:height 0.2s;"></div></div><div style="font-size:10px;color:var(--text-muted);margin-top:2px;">${counts[i]}</div></div>`;
      })
      .join("");
  }

  diceInput.addEventListener("keydown", (e) => {
    if (
      e.ctrlKey ||
      e.metaKey ||
      [
        "Backspace",
        "Delete",
        "ArrowLeft",
        "ArrowRight",
        "Tab",
        "Enter",
        "Home",
        "End",
      ].includes(e.key)
    )
      return;
    if (!/^[1-6]$/.test(e.key)) {
      e.preventDefault();
      return;
    }
    e.preventDefault();
    const start = diceInput.selectionStart,
      end = diceInput.selectionEnd;
    const insert = e.key + " ";
    diceInput.value =
      diceInput.value.slice(0, start) + insert + diceInput.value.slice(end);
    diceInput.selectionStart = diceInput.selectionEnd = start + insert.length;
    document.getElementById("roll-for-me-warn").classList.add("hidden");
    updateDiceStats();
  });
  diceInput.addEventListener("paste", (e) => {
    e.preventDefault();
    const text = (e.clipboardData || window.clipboardData).getData("text");
    const digits = text.split("").filter((c) => /[1-6]/.test(c));
    const lines = [];
    for (let i = 0; i < digits.length; i += 10)
      lines.push(digits.slice(i, i + 10).join(" "));
    const start = diceInput.selectionStart;
    diceInput.value =
      diceInput.value.slice(0, start) +
      lines.join("\n") +
      diceInput.value.slice(diceInput.selectionEnd);
    document.getElementById("roll-for-me-warn").classList.add("hidden");
    updateDiceStats();
  });
  diceInput.addEventListener("input", () => {
    const raw = diceInput.value;
    if (/[^1-6 \n]/.test(raw)) {
      const digits = raw.split("").filter((c) => /[1-6]/.test(c));
      const lines = [];
      for (let i = 0; i < digits.length; i += 10)
        lines.push(digits.slice(i, i + 10).join(" "));
      diceInput.value = lines.join("\n");
    }
    document.getElementById("roll-for-me-warn").classList.add("hidden");
    updateDiceStats();
  });
  updateDiceStats();

  document.getElementById("btn-roll-for-me").addEventListener("click", () => {
    const count =
      100 +
      Math.floor((crypto.getRandomValues(new Uint8Array(1))[0] / 255) * 200);
    const rolls = [];
    while (rolls.length < count) {
      const buf = crypto.getRandomValues(
        new Uint8Array(Math.ceil((count - rolls.length) * 1.5)),
      );
      for (const b of buf) {
        if (b < 252) {
          rolls.push((b % 6) + 1);
          if (rolls.length >= count) break;
        }
      }
    }
    const lines = [];
    for (let i = 0; i < rolls.length; i += 10)
      lines.push(rolls.slice(i, i + 10).join(" "));
    diceInput.value = lines.join("\n");
    document.getElementById("roll-for-me-warn").classList.remove("hidden");
    updateDiceStats();
  });

  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document
        .querySelectorAll(".tab")
        .forEach((t) => t.classList.remove("active"));
      document
        .querySelectorAll(".tab-content")
        .forEach((c) => c.classList.add("hidden"));
      tab.classList.add("active");
      document
        .getElementById("tab-" + tab.dataset.tab)
        .classList.remove("hidden");
    });
  });

  function makePassphraseToggle(inputId, btnId) {
    const btn = document.getElementById(btnId),
      inp = document.getElementById(inputId);
    if (!btn || !inp) return;
    btn.addEventListener("click", () => {
      const showing = inp.type === "text";
      inp.type = showing ? "password" : "text";
      btn.textContent = showing ? "👁" : "🙈";
    });
  }
  makePassphraseToggle("passphrase", "passphrase-toggle");
  makePassphraseToggle("passphrase-confirm", "passphrase-confirm-toggle");
  makePassphraseToggle("import-passphrase", "import-passphrase-toggle");
  makePassphraseToggle("hd-passphrase", "hd-passphrase-toggle");

  const ppField = document.getElementById("passphrase");
  const ppConfirmWrap = document.getElementById("passphrase-confirm-wrap");
  const ppConfirm = document.getElementById("passphrase-confirm");
  const ppMatchMsg = document.getElementById("passphrase-match-msg");
  function checkPassphraseMatch() {
    const a = ppField.value,
      b = ppConfirm.value;
    if (!b) {
      ppMatchMsg.textContent = "";
      return;
    }
    if (a === b) {
      ppMatchMsg.style.color = "var(--green)";
      ppMatchMsg.textContent = "✓ passphrases match";
    } else {
      ppMatchMsg.style.color = "var(--red)";
      ppMatchMsg.textContent = "passphrases do not match - typo risk!";
    }
  }
  ppField.addEventListener("input", () => {
    ppConfirmWrap.style.display = ppField.value ? "block" : "none";
    if (!ppField.value) {
      ppConfirm.value = "";
      ppMatchMsg.textContent = "";
    }
    checkPassphraseMatch();
  });
  ppConfirm.addEventListener("input", checkPassphraseMatch);

  function toast(msg, type = "success") {
    if (window.__katQuiet) return;
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    const icon = type === "success" ? "✓" : type === "error" ? "✗" : "⚠";
    el.innerHTML = `<span>${icon}</span><span>${esc(msg)}</span>`;
    document.getElementById("toast-container").appendChild(el);
    setTimeout(() => el.remove(), 3000);
  }

  let clipTimer = null;
  function legacyCopy(text) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.cssText =
      "position:fixed;top:0;left:0;opacity:0;pointer-events:none;";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } finally {
      document.body.removeChild(ta);
    }
    if (!ok) throw new Error("execCommand copy refused");
  }
  function scheduleClipboardClear() {
    clearTimeout(clipTimer);
    clipTimer = setTimeout(async () => {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText)
          await navigator.clipboard.writeText(" ");
        else legacyCopy(" ");
      } catch (_) {
        try {
          legacyCopy(" ");
        } catch (__) {}
      }
    }, 20000);
  }
  async function copyText(text, btn) {
    try {
      let done = false;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        try {
          await navigator.clipboard.writeText(text);
          done = true;
        } catch (_) {}
      }
      if (!done) legacyCopy(text);
      scheduleClipboardClear();
      if (btn) {
        btn.textContent = "copied";
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = "copy";
          btn.classList.remove("copied");
        }, 1500);
      }
    } catch {
      toast("copy failed - select text manually", "error");
    }
  }

  function renderQR(text, canvas, size = 160) {
    try {
      window.QRCode.generate(text, canvas, size);
    } catch (e) {
      console.error("QR error:", e);
      canvas.width = canvas.height = size;
      const qc = canvas.getContext("2d");
      qc.fillStyle = "#fff";
      qc.fillRect(0, 0, size, size);
      qc.fillStyle = "#c00";
      qc.font = "bold 12px monospace";
      qc.textAlign = "center";
      qc.fillText("QR FAILED", size / 2, size / 2 - 6);
      qc.fillText("use printed text", size / 2, size / 2 + 10);
    }
  }

  function walletTypeClass(type) {
    return type === "LEGACY"
      ? "legacy"
      : type === "SEGWIT"
        ? "segwit"
        : type === "TAPROOT"
          ? "taproot"
          : "native";
  }

  function createInlineQRButton(text, label, isPrivate) {
    const btn = document.createElement("button");
    btn.className = "copy-btn qr-inline-btn";
    btn.textContent = "QR";
    let popover = null;

    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      if (popover) {
        popover.remove();
        popover = null;
        btn.textContent = "QR";
        btn.classList.remove("active");
        return;
      }
      document.querySelectorAll(".qr-popover-open").forEach((p) => {
        p.remove();
        const prevBtn = document.querySelector(".qr-inline-btn.active");
        if (prevBtn) {
          prevBtn.textContent = "QR";
          prevBtn.classList.remove("active");
        }
      });

      popover = document.createElement("div");
      popover.className = "qr-popover-open";

      const btnRect = btn.getBoundingClientRect();
      const popWidth = 200;
      let leftPos = btnRect.left;
      if (leftPos + popWidth > window.innerWidth - 8) {
        leftPos = window.innerWidth - popWidth - 8;
      }

      popover.style.cssText = `
                position:fixed;
                z-index:9000;
                background:#1a1a1a;
                border-radius:6px;
                padding:14px;
                box-shadow:0 8px 40px rgba(0,0,0,0.85);
                display:flex;flex-direction:column;align-items:center;gap:8px;
                border:2px solid ${isPrivate ? "#ff3333" : "#00ff41"};
                min-width:${popWidth}px;
                left:${leftPos + 35}px;
                top:${Math.min(btnRect.bottom + 6, window.innerHeight - 240)}px;
              `;

      const lbl = document.createElement("div");
      lbl.style.cssText =
        "font-size:10px;color:#aaa;font-family:var(--font-mono);letter-spacing:1px;text-transform:uppercase;font-weight:600;text-align:center;margin-bottom:2px;";

      lbl.textContent = label;
      const canvas = document.createElement("canvas");
      canvas.className = "qr";

      popover.appendChild(lbl);

      const canvasWrap = document.createElement("div");
      canvasWrap.style.cssText =
        "background:#fff;padding:8px;border-radius:3px;";
      canvasWrap.appendChild(canvas);
      popover.appendChild(canvasWrap);

      document.body.appendChild(popover);
      renderQR(text, canvas, 180);
      btn.textContent = "QR";
      btn.classList.add("active");

      const closeHandler = (ev) => {
        if (!popover.contains(ev.target) && ev.target !== btn) {
          popover.remove();
          popover = null;
          btn.textContent = "QR";
          btn.classList.remove("active");
          document.removeEventListener("click", closeHandler);
        }
      };
      setTimeout(() => document.addEventListener("click", closeHandler), 0);
    });
    return btn;
  }

  function renderWalletCard(w, index) {
    const cls = walletTypeClass(w.walletType);
    const div = document.createElement("div");
    div.className = "wallet-card";
    const mnemonicWords = w.mnemonic.split(" ");
    const wordCount = mnemonicWords.length;
    const cols = wordCount === 24 ? 6 : 6;

    div.innerHTML = `
                <div class="wallet-type-badge badge-${cls}">${esc(w.typeName)} - #${index + 1}</div>
                <div class="wallet-fields">
                  <div class="field-group">
                    <div class="field-label">Receiving Address (PUBLIC - safe to share)</div>
                    <div class="field-value address" id="fv-addr-${index}">
                      <span>${esc(w.address)}</span>
                      <div style="display:flex;gap:4px;flex-shrink:0;">
                        <button class="copy-btn" data-copy="${esc(w.address)}">copy</button>
                        <span id="qr-addr-slot-${index}"></span>
                      </div>
                    </div>
                  </div>
                  <div class="field-group">
                    <div class="field-label">Private Key WIF (KEEP SECRET - never share)${w.walletType === "TAPROOT" ? " · INTERNAL KEY - import via tr() descriptor only" : ""}</div>
                    <div class="field-value wif" id="fv-wif-${index}">
                      <span>${esc(w.privateKeyWIF)}</span>
                      <div style="display:flex;gap:4px;flex-shrink:0;">
                        <button class="copy-btn" data-copy="${esc(w.privateKeyWIF)}">copy</button>
                        <span id="qr-wif-slot-${index}"></span>
                      </div>
                    </div>
                  </div>
                  <div class="field-group">
                    <div class="field-label" style="display:flex;align-items:center;justify-content:space-between;">
                      <span>Seed Phrase - BIP39 Mnemonic (${wordCount} words)</span>
                      <div style="display:flex;gap:6px;align-items:center;">
                        <button class="copy-btn copy-mnemonic-btn" data-mnemonic="${esc(w.mnemonic)}" style="font-size:10px;padding:3px 10px;">⎘ copy words</button>
                        <span id="qr-seed-slot-${index}"></span>
                      </div>
                    </div>
                    <div class="field-value mnemonic" id="fv-seed-${index}">
                      <div style="display:grid;grid-template-columns:repeat(${cols},1fr);gap:6px;">
                        ${mnemonicWords.map((word, i) => `<span class="word-chip"><span class="word-num">${i + 1}</span><span class="word-text">${esc(word)}</span></span>`).join("")}
                      </div>
                    </div>
                  </div>
                  <div class="field-group">
                    <div class="field-label">Derivation Path (address)</div>
                    <div class="field-value text-dim small" style="font-size:11px;color:var(--text-dim);">${esc(w.path)}</div>
                  </div>

                  <div class="field-group">
                    <div class="field-label">Account Path</div>
                    <div class="field-value text-dim small" style="font-size:11px;color:var(--text-dim);">${esc(w.accountPath || "-")}</div>
                  </div>

                  <div class="field-group">
                    <div class="field-label">Account Extended Public Key (${esc(w.accountExtendedPublicKeyType || "xpub")})</div>
                    <div class="field-value break-all" style="color:var(--text);">
                      <span>${esc(w.accountExtendedPublicKey || "-")}</span>
                      <button class="copy-btn" data-copy="${esc(w.accountExtendedPublicKey || "")}">copy</button>
                      <span id="qr-xpub-slot-${index}"></span>

                    </div>
                  </div>

                  <div class="field-group">
                    <div class="field-label">Master Fingerprint</div>
                    <div class="field-value text-dim small mono">
                    <span>${esc(w.masterFingerprint || "-")}</span>
                      <div style="display:flex;gap:4px;flex-shrink:0;">
                        <button class="copy-btn" data-copy="${esc(w.masterFingerprint || "")}">copy</button>
                        <span id="qr-fingerprint-slot-${index}"></span>
                      </div>
                    </div>
                  </div>

                  <div class="field-group">
                    <div class="field-label" style="color:var(--red); display:flex; justify-content:space-between; align-items:center;"><span>Master Seed Hex - KEEP SECRET</span><button class="reveal-btn" data-reveal-target="master-seedhex-${index}" style="font-size:10px; padding:2px 8px;">REVEAL</button></div><div class="field-value privkey hidden" id="master-seedhex-${index}">
                    <span>${esc(w.masterSeedHex || "-")}</span>
                    <div style="display:flex; gap:4px; flex-shrink:0;">
                      <button class="copy-btn" data-copy="${esc(w.masterSeedHex || "")}">copy</button>
                      <span id="qr-seedhex-slot-${index}"></span>
                    </div>
                  </div>
                  </div>

                  <div class="field-group">
                    <div class="field-label" style="color:var(--red); display:flex; justify-content:space-between; align-items:center;">
                      <span>MASTER XPRV - CAN SPEND ALL FUNDS</span>
                      <button class="reveal-btn" data-reveal-target="master-xprv-${index}" style="font-size:10px; padding:2px 8px;">REVEAL</button>
                    </div>
                    <div class="field-value privkey hidden" id="master-xprv-${index}">
                      <span>${esc(w.masterXprv || "-")}</span>
                      <div style="display:flex; gap:4px; flex-shrink:0;">
                        <button class="copy-btn" data-copy="${esc(w.masterXprv || "")}">copy</button>
                        <span id="qr-master-xprv-slot-${index}"></span>
                      </div>
                    </div>
                  </div>

                  <div class="field-group">
                  <div class="field-label">Master Extended Public Key (xpub)</div>
                  <div class="field-value break-all" style="color:var(--text);">
                    <span>${esc(w.masterXpub || "-")}</span>
                    <div style="display:flex; gap:4px; flex-shrink:0;">
                      <button class="copy-btn" data-copy="${esc(w.masterXpub || "")}">copy</button>
                      <span id="qr-master-xpub-slot-${index}"></span>
                    </div>
                  </div>
                </div>
                `;

    div
      .querySelectorAll(".copy-btn[data-copy]")
      .forEach((btn) =>
        btn.addEventListener("click", () => copyText(btn.dataset.copy, btn)),
      );
    div
      .querySelectorAll(".copy-mnemonic-btn")
      .forEach((btn) =>
        btn.addEventListener("click", () =>
          copyText(btn.dataset.mnemonic, btn),
        ),
      );

    const addrQrBtn = createInlineQRButton(w.address, "Address QR", false);
    document.createElement("span");
    div.querySelector(`#qr-addr-slot-${index}`).appendChild(addrQrBtn);

    const wifQrBtn = createInlineQRButton(
      w.privateKeyWIF,
      "WIF Key Private",
      true,
    );
    div.querySelector(`#qr-wif-slot-${index}`).appendChild(wifQrBtn);

    const seedQrBtn = createInlineQRButton(
      w.mnemonic,
      "Seed Phrase | Private",
      true,
    );
    div.querySelector(`#qr-seed-slot-${index}`).appendChild(seedQrBtn);

    const xpubQrBtn = createInlineQRButton(
      w.accountExtendedPublicKey || "",
      "Account Extended Public Key",
      false,
    );
    div.querySelector(`#qr-xpub-slot-${index}`).appendChild(xpubQrBtn);

    const fingerprintQrBtn = createInlineQRButton(
      w.masterFingerprint || "",
      "Master Fingerprint",
      false,
    );
    div
      .querySelector(`#qr-fingerprint-slot-${index}`)
      .appendChild(fingerprintQrBtn);

    const seedHexQrBtn = createInlineQRButton(
      w.masterSeedHex || "",
      "Master Seed Hex | PRIVATE",
      true,
    );
    div.querySelector(`#qr-seedhex-slot-${index}`).appendChild(seedHexQrBtn);

    const masterXprvQrBtn = createInlineQRButton(
      w.masterXprv || "",
      "Master XPRV | PRIVATE",
      true,
    );
    div
      .querySelector(`#qr-master-xprv-slot-${index}`)
      .appendChild(masterXprvQrBtn);

    const masterXpubQrBtn = createInlineQRButton(
      w.masterXpub || "",
      "Master XPUB",
      false,
    );
    div
      .querySelector(`#qr-master-xpub-slot-${index}`)
      .appendChild(masterXpubQrBtn);

    div.querySelectorAll(".reveal-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetId = btn.dataset.revealTarget;
        const target = document.getElementById(targetId);
        if (!target) return;
        if (target.classList.contains("hidden")) {
          target.classList.remove("hidden");
          btn.textContent = "HIDE";
          btn.style.borderColor = "var(--red)";
          btn.style.color = "var(--red)";
        } else {
          target.classList.add("hidden");
          btn.textContent = "REVEAL";
          btn.style.borderColor = "";
          btn.style.color = "";
        }
      });
    });

    return div;
  }

  let generatedWallets = [];

  async function generate() {
    const btn = document.getElementById("generate-btn"),
      spinner = document.getElementById("gen-spinner");
    const btnText = document.getElementById("gen-btn-text"),
      area = document.getElementById("results-area");
    const actionRow = document.getElementById("action-row"),
      wipeBtn = document.getElementById("wipe-btn");
    const walletType = document.getElementById("wallet-type").value;
    const wordCount = parseInt(document.getElementById("word-count").value);
    const quantity = parseInt(document.getElementById("quantity").value);
    const passphrase = document.getElementById("passphrase").value;

    btn.disabled = true;
    spinner.classList.remove("hidden");
    btnText.textContent = "Generating";
    area.innerHTML = `<div class="loading-state"><div class="spinner"></div><div class="text-dim">Generating wallet<span class="loading-dots"></span></div></div>`;

    try {
      if (!katPassed)
        throw new Error(
          "self-test has not passed (or is still running) - refusing to generate",
        );
      if (
        passphrase &&
        document.getElementById("passphrase-confirm").value !== passphrase
      )
        throw new Error(
          "passphrase confirmation does not match - fix the typo before generating",
        );
      if (entropyMode === "dice" && !diceValid)
        throw new Error(
          "dice entropy not ready - enter at least 99 rolls (1-6)",
        );
      if (entropyMode === "string") {
        const str = document.getElementById("string-input").value;
        if (!str || str.length < 1)
          throw new Error("enter a string to derive wallet from");
        if (str.length < 20)
          throw new Error(
            "string too short - minimum 20 characters, 50+ strongly recommended",
          );
      }

      generatedWallets = [];
      const note = document.getElementById("entropy-mode-change-note");
      if (note) note.style.display = "none";

      for (let i = 0; i < quantity; i++) {
        let mnemonic;
        if (entropyMode === "dice") {
          mnemonic = await generateMnemonicWithDice(
            diceInput.value,
            wordCount,
            i,
            diceDeterministic,
            readDiceVer(),
          );
        } else if (entropyMode === "string") {
          const sv = document.getElementById("string-input").value;
          mnemonic = await deriveStringMnemonic(
            document.getElementById("string-kdf-version").value,
            sv,
            i,
            wordCount,
            ITER_OVERRIDE || STRING_V2_ITERS,
          );
        } else {
          const extraBytes = new Uint8Array(mouseEntropySamples.length * 4);
          mouseEntropySamples.forEach((s, i) =>
            new DataView(extraBytes.buffer).setUint32(i * 4, s >>> 0, false),
          );
          mnemonic = await generateMnemonic(
            wordCount === 24 ? 256 : 128,
            extraBytes,
          );
        }
        const w = await generateWalletFromMnemonic(
          mnemonic,
          passphrase,
          walletType,
        );
        w.recipe = buildRecipe(i, wordCount, walletType, !!passphrase);
        w.generatedAt = new Date().toISOString();
        w.addressSha256 = await sha256Hex(w.address);
        generatedWallets.push(w);
      }

      area.innerHTML = "";
      for (let i = 0; i < generatedWallets.length; i++)
        area.appendChild(renderWalletCard(generatedWallets[i], i));

      for (const w of generatedWallets) {
        const s = await mnemonicToSeed(w.mnemonic, passphrase);
        const nd = await deriveBIP32Node(s, w.path);
        s.fill(0);
        if (bytesToHex(nd.privateKey) !== w.privateKeyHex)
          throw new Error(
            "CRITICAL: mnemonic does not regenerate the displayed key",
          );
      }
      const validationResults = await Promise.all(
        generatedWallets.map((w) => validateRoundTrip(w)),
      );
      const failed = validationResults.filter((r) => !r.valid);
      if (failed.length > 0) {
        secureWipeAll(generatedWallets);
        generatedWallets = [];
        area.innerHTML = "";
        throw new Error(
          "CRITICAL: Round-trip validation failed!\n" +
            failed.flatMap((r) => r.errors).join("\n"),
        );
      }
      validationResults.forEach((r, i) => {
        const card = area.children[i];
        if (!card) return;
        const badge = document.createElement("div");
        badge.style.cssText =
          "font-size:11px;color:var(--green);font-family:var(--font-mono);margin-bottom:8px;letter-spacing:1px;";
        badge.textContent =
          "ROUND-TRIP VALIDATED - address re-derived from WIF key matches";
        card.insertBefore(badge, card.firstChild);
      });

      actionRow.classList.remove("hidden");
      wipeBtn.classList.remove("hidden");
      toast(
        `${quantity} wallet${quantity > 1 ? "s" : ""} generated & validated`,
        "success",
      );
      buildPrintArea();
    } catch (e) {
      console.error(e);
      try {
        secureWipeAll(generatedWallets);
      } catch (_) {}
      area.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text"><strong>Generation failed</strong> ${esc(e.message)}</div></div>`;
      toast("generation failed: " + e.message, "error");
    }
    btn.disabled = false;
    spinner.classList.add("hidden");
    btnText.textContent = "⊕ Generate Wallet";
  }

  document.getElementById("generate-btn").addEventListener("click", generate);

  document.getElementById("wipe-btn").addEventListener("click", () => {
    secureWipeAll(generatedWallets);
    generatedWallets = [];
    document.getElementById("action-row").classList.add("hidden");
    document.getElementById("wipe-btn").classList.add("hidden");
    document.getElementById("results-area").innerHTML = "";
    if (window.__unlockResults) window.__unlockResults();
    toast("cleared from screen", "success");
    const note = document.getElementById("entropy-mode-change-note");
    if (note) note.style.display = "none";

    let warnBanner = document.getElementById("wipe-security-warning");
    if (!warnBanner) {
      warnBanner = document.createElement("div");
      warnBanner.id = "wipe-security-warning";
      warnBanner.style.cssText = `
      background: rgba(255, 51, 51, 0.15);
      border: 1px solid var(--red);
      border-radius: var(--radius);
      padding: 10px 14px;
      margin: 12px 0;
      font-size: 12px;
      font-family: var(--font-mono);
      color: var(--red);
      text-align: center;
    `;
      warnBanner.innerHTML = `
       <strong>Screen cleared.</strong> For full security: 
      <strong>close this tab and reboot</strong> before reconnecting to any network.
      JavaScript cannot guarantee memory zeroing.
    `;
      const resultsParent = document.getElementById("results-area").parentNode;
      resultsParent.insertBefore(
        warnBanner,
        document.getElementById("results-area"),
      );
    } else {
      warnBanner.style.display = "block";
    }
    setTimeout(() => {
      if (warnBanner) warnBanner.style.display = "none";
    }, 8000);
  });

  function buildPrintArea() {
    const area = document.getElementById("print-area");
    area.innerHTML =
      '<h2 style="font-size:18px;margin-bottom:16px;font-family:monospace">BITCOIN PAPER WALLETS - GENERATED OFFLINE</h2>';
    generatedWallets.forEach((w, i) => {
      const passphraseNote = w.passphrase
        ? `<div class="print-label" style="margin-top:10px;padding:6px 8px;border:1.5px solid #c8a000;border-radius:3px;color:#c8a000;font-weight:bold;">BIP39 PASSPHRASE (25TH WORD) WAS USED<br><span style="font-weight:normal;font-size:11px;">This wallet CANNOT be recovered from the seed phrase alone.</span></div>`
        : "";
      const addrCanvas = document.createElement("canvas");
      const wifCanvas = document.createElement("canvas");
      const seedCanvas = document.createElement("canvas");
      const d = document.createElement("div");
      d.className = "print-wallet";
      d.innerHTML = `
                  <div style="font-size:14px;font-weight:bold;margin-bottom:8px;font-family:monospace">WALLET #${i + 1} - ${esc(w.typeName)}</div>
                  <div class="print-section">
                    <div class="print-label">⬤ PUBLIC - Receiving Address (safe to share)</div>
                    <div class="print-value">${esc(w.address)}</div>
                    <div class="print-qr" data-pqr="addr"></div>
                    ${verifyHtml(w)}
                  </div>
                  <div class="print-fold-line">▼ FOLD HERE - KEEP PRIVATE ▼</div>
                  <div class="print-section">
                    <div class="print-label">PRIVATE KEY WIF - NEVER SHARE${w.walletType === "TAPROOT" ? " · INTERNAL KEY - import via tr() descriptor only" : ""}</div>
                    <div class="print-value">${esc(w.privateKeyWIF)}</div>
                    <div class="print-qr" data-pqr="wif"></div>
                    <div class="print-label" style="margin-top:14px;">BIP39 SEED PHRASE (${w.mnemonic.split(" ").length} words) - NEVER SHARE</div>
                    <div class="print-value">${esc(w.mnemonic)}</div>
                    <div class="print-qr" data-pqr="seed"></div>
                    <div class="print-label" style="margin-top:8px;">DERIVATION PATH: ${esc(w.path)}</div>
                    ${passphraseNote}
                    ${recipeHtml(w)}
                  </div>
                  <div class="print-warning">NEVER enter your private key or seed phrase on any website or device connected to the internet.</div>`;
      d.querySelector('[data-pqr="addr"]').appendChild(addrCanvas);
      d.querySelector('[data-pqr="wif"]').appendChild(wifCanvas);
      d.querySelector('[data-pqr="seed"]').appendChild(seedCanvas);
      area.appendChild(d);
      renderQR(w.address, addrCanvas, 120);
      renderQR(w.privateKeyWIF, wifCanvas, 120);
      renderQR(w.mnemonic, seedCanvas, 120);
    });
  }

  document
    .getElementById("print-btn")
    .addEventListener("click", () => window.print());
  document.getElementById("export-txt-btn").addEventListener("click", () => {
    if (!generatedWallets.length) return;
    const lines = [
      "BITCOIN PAPER WALLETS - GENERATED OFFLINE",
      "=".repeat(60),
      "",
    ];
    generatedWallets.forEach((w, i) => {
      lines.push(`WALLET #${i + 1} - ${w.typeName}`);
      lines.push(`Address:     ${w.address}`);
      lines.push(
        `WIF Key:     ${w.privateKeyWIF}` +
          (w.walletType === "TAPROOT"
            ? "   (INTERNAL KEY - import via tr() descriptor only)"
            : ""),
      );
      lines.push(`Mnemonic:    ${w.mnemonic}`);
      lines.push(`Path:        ${w.path}`);
      lines.push(...verifyLines(w));
      lines.push(...recipeLines(w));
      if (w.passphrase)
        lines.push(
          `Passphrase:  A BIP39 PASSPHRASE WAS USED\n             Back up your passphrase separately - without it funds are LOST.`,
        );
      lines.push("");
      lines.push(
        "! SECURITY: Store private key in a secure physical location.",
      );
      lines.push("! Never enter your seed phrase on any online device.");
      lines.push("-".repeat(60));
      lines.push("");
    });
    const blob = new Blob([lines.join("\n")], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `btc-wallets-${Date.now()}.txt`;
    a.click();
    URL.revokeObjectURL(a.href);
    toast("TXT exported - store securely!", "warn");
  });

  const importBtn = document.getElementById("import-btn");
  const mnemonicValidMsg = document.getElementById("mnemonic-valid-msg");
  let importWordCount = 12;

  function buildWordGrid(gridId, count) {
    const grid = document.getElementById(gridId);
    grid.innerHTML = "";
    for (let i = 1; i <= count; i++) {
      const wrap = document.createElement("div");
      wrap.className = "word-input-wrap";
      wrap.innerHTML = `<span class="word-input-num">${i}</span>
                  <input class="word-input-field" type="text" id="word-${gridId}-${i}"
                    placeholder="word" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false">`;
      grid.appendChild(wrap);
    }
    grid.querySelectorAll(".word-input-field").forEach((inp, idx, all) => {
      inp.addEventListener("input", () => {
        inp.value = inp.value.toLowerCase().replace(/[^a-z]/g, "");
        validateImportWords();
      });
      inp.addEventListener("keydown", (e) => {
        if (e.key === " " || e.key === "Tab" || e.key === "Enter") {
          e.preventDefault();
          if (idx + 1 < all.length) all[idx + 1].focus();
        }
      });
      inp.addEventListener("paste", (e) => {
        e.preventDefault();
        const text = (e.clipboardData || window.clipboardData).getData("text");
        const words = text
          .trim()
          .toLowerCase()
          .split(/\s+/)
          .filter((w) => w.length > 0);
        if (words.length > 1) {
          words.forEach((word, wi) => {
            if (idx + wi < all.length)
              all[idx + wi].value = word.replace(/[^a-z]/g, "");
          });
          all[Math.min(idx + words.length, all.length - 1)].focus();
        } else inp.value = (words[0] || "").replace(/[^a-z]/g, "");
        validateImportWords();
      });
    });
  }

  function getImportMnemonic() {
    const gridId = importWordCount === 12 ? "word-grid-12" : "word-grid-24";
    return Array.from(
      document.getElementById(gridId).querySelectorAll(".word-input-field"),
    )
      .map((inp) => inp.value.trim())
      .filter((w) => w.length > 0)
      .join(" ");
  }

  let importValidTimeout;
  async function validateImportWords() {
    clearTimeout(importValidTimeout);
    importValidTimeout = setTimeout(async () => {
      const mnemonic = getImportMnemonic();
      const words = mnemonic.split(" ").filter((w) => w);
      const gridId = importWordCount === 12 ? "word-grid-12" : "word-grid-24";
      const allInputs = document
        .getElementById(gridId)
        .querySelectorAll(".word-input-field");
      if (words.length < importWordCount) {
        mnemonicValidMsg.classList.add("hidden");
        importBtn.disabled = true;
        allInputs.forEach(
          (inp) =>
            (inp.closest(".word-input-wrap").className = "word-input-wrap"),
        );
        return;
      }
      const valid = await validateMnemonic(mnemonic);
      mnemonicValidMsg.classList.remove("hidden");
      if (valid) {
        mnemonicValidMsg.className = "validation-msg valid";
        mnemonicValidMsg.innerHTML =
          "✓ Valid BIP39 mnemonic - checksum correct";
        importBtn.disabled = false;
        allInputs.forEach(
          (inp) =>
            (inp.closest(".word-input-wrap").className =
              "word-input-wrap valid"),
        );
      } else {
        mnemonicValidMsg.className = "validation-msg invalid";
        mnemonicValidMsg.innerHTML =
          "Invalid mnemonic - check spelling or word order";
        importBtn.disabled = true;
        allInputs.forEach(
          (inp) =>
            (inp.closest(".word-input-wrap").className =
              "word-input-wrap invalid"),
        );
      }
    }, 400);
  }

  document
    .getElementById("import-word-count-toggle")
    .addEventListener("click", () => {
      importWordCount = importWordCount === 12 ? 24 : 12;
      document.getElementById("import-word-count-toggle").textContent =
        importWordCount === 12 ? "12 WORDS" : "24 WORDS";
      document
        .getElementById("word-grid-12")
        .classList.toggle("hidden", importWordCount !== 12);
      document
        .getElementById("word-grid-24")
        .classList.toggle("hidden", importWordCount !== 24);
      mnemonicValidMsg.classList.add("hidden");
      importBtn.disabled = true;
    });

  document
    .getElementById("import-paste-btn")
    .addEventListener("click", async () => {
      try {
        let text;
        if (navigator.clipboard && navigator.clipboard.readText)
          text = await navigator.clipboard.readText();
        else {
          toast("clipboard access denied, type words manually", "warn");
          return;
        }
        const words = text
          .trim()
          .toLowerCase()
          .split(/\s+/)
          .filter((w) => w.length > 0);
        const count = words.length === 24 ? 24 : 12;
        if (count !== importWordCount) {
          importWordCount = count;
          document.getElementById("import-word-count-toggle").textContent =
            count + " WORDS";
          document
            .getElementById("word-grid-12")
            .classList.toggle("hidden", count !== 12);
          document
            .getElementById("word-grid-24")
            .classList.toggle("hidden", count !== 24);
        }
        const inputs = document
          .getElementById(count === 12 ? "word-grid-12" : "word-grid-24")
          .querySelectorAll(".word-input-field");
        inputs.forEach((inp, i) => {
          inp.value = (words[i] || "").replace(/[^a-z]/g, "");
        });
        validateImportWords();
        toast("mnemonic pasted", "success");
      } catch (e) {
        toast("clipboard access denied - type words manually", "warn");
      }
    });

  buildWordGrid("word-grid-12", 12);
  buildWordGrid("word-grid-24", 24);

  let deriveMode = "single";
  document
    .getElementById("derive-mode-single")
    .addEventListener("click", () => {
      deriveMode = "single";
      document.getElementById("derive-mode-single").style.background =
        "rgba(0,255,65,0.1)";
      document.getElementById("derive-mode-single").style.color =
        "var(--green)";
      document.getElementById("derive-mode-range").style.background =
        "transparent";
      document.getElementById("derive-mode-range").style.color =
        "var(--text-dim)";
      document.getElementById("derive-single-opts").classList.remove("hidden");
      document.getElementById("derive-range-opts").classList.add("hidden");
      document.getElementById("import-btn").textContent = "↓ Derive Wallet";
    });
  document.getElementById("derive-mode-range").addEventListener("click", () => {
    deriveMode = "range";
    document.getElementById("derive-mode-range").style.background =
      "rgba(0,255,65,0.1)";
    document.getElementById("derive-mode-range").style.color = "var(--green)";
    document.getElementById("derive-mode-single").style.background =
      "transparent";
    document.getElementById("derive-mode-single").style.color =
      "var(--text-dim)";
    document.getElementById("derive-range-opts").classList.remove("hidden");
    document.getElementById("derive-single-opts").classList.add("hidden");
    document.getElementById("import-btn").textContent = "⋮ Derive Addresses";
  });

  importBtn.addEventListener("click", async () => {
    const mnemonic = getImportMnemonic();
    const resultsDiv = document.getElementById("import-results");
    importBtn.disabled = true;

    if (deriveMode === "single") {
      const walletType = document.getElementById("import-wallet-type").value;
      const passphrase = document.getElementById("import-passphrase").value;
      const addrIndex =
        parseInt(document.getElementById("import-addr-index").value) || 0;
      resultsDiv.innerHTML = `<div class="loading-state"><div class="spinner"></div><div class="text-dim">Deriving wallet<span class="loading-dots"></span></div></div>`;
      try {
        const w = await generateWalletFromMnemonic(
          mnemonic,
          passphrase,
          walletType,
          0,
          addrIndex,
        );
        const vr = await validateRoundTrip(w);
        if (!vr.valid)
          throw new Error(
            "round-trip validation failed: " + vr.errors.join(", "),
          );
        resultsDiv.innerHTML = "";
        resultsDiv.appendChild(renderWalletCard(w, 0));
        toast("wallet derived", "success");
      } catch (e) {
        resultsDiv.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text"><strong>error</strong> ${esc(e.message)}</div></div>`;
      }
    } else {
      const walletType = document.getElementById("hd-wallet-type").value;
      const passphrase = document.getElementById("hd-passphrase").value;
      const count = parseInt(document.getElementById("hd-count").value);
      const branch = parseInt(document.getElementById("hd-branch").value);
      const accountIndex = parseInt(
        document.getElementById("hd-account").value,
      );
      const customPath = document.getElementById("hd-custom-path").value.trim();
      try {
        const startIndexRaw = document
          .getElementById("hd-start-index")
          .value.trim();
        const startIndex =
          startIndexRaw === "" ? 0 : parseInt(startIndexRaw, 10);
        if (
          isNaN(startIndex) ||
          !Number.isInteger(startIndex) ||
          startIndex < 0 ||
          startIndex > 2147483647
        ) {
          resultsDiv.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text"><strong>Invalid start index</strong> - must be 0-2,147,483,647</div></div>`;
          importBtn.disabled = false;
          return;
        }
        resultsDiv.innerHTML = `<div class="loading-state"><div class="spinner"></div><div class="text-dim">Deriving ${count} addresses<span class="loading-dots"></span></div></div>`;
        const addresses = await deriveMultipleAddresses(
          mnemonic,
          passphrase,
          walletType,
          count,
          branch,
          accountIndex,
          customPath || null,
          startIndex,
        );

        const validatedAddresses = [];
        for (const a of addresses) {
          const mockWallet = {
            privateKeyWIF: a.privateKeyWIF,
            walletType: walletType,
            address: a.address,
          };
          const vr = await validateRoundTrip(mockWallet);
          if (!vr.valid) {
            throw new Error(
              `Round‑trip validation failed for address index ${a.index}: ${vr.errors.join(", ")}`,
            );
          }
          validatedAddresses.push(a);
        }

        resultsDiv.innerHTML = `
                    <div class="section">
                      <div class="section-header"><span class="dot"></span>Derived Addresses - ${walletType.replace("_", " ")} · ${count} addresses</div>
                      <div class="section-body" style="padding:0;overflow-x:auto;">
                        <table class="addr-table">
                          <thead><tr><th>#</th><th>Path</th><th>Address</th><th>WIF Private Key</th></tr></thead>
                          <tbody>
                            ${addresses
                              .map(
                                (a) => `
                              <tr>
                                <td class="td-index">${a.index}</td>
                                <td class="td-path">${esc(a.path)}</td>
                                <td class="td-addr" style="position:relative;">
                                  <span style="word-break:break-all;">${a.address}</span>
                                  <div style="display:flex;gap:4px;margin-top:4px;flex-wrap:wrap;">
                                    <button class="copy-btn" data-copy="${a.address}">copy</button>
                                    <span class="row-qr-slot-addr"></span>
                                  </div>
                                </td>
                                <td class="td-wif" style="position:relative;">
                                  <span style="word-break:break-all;color:var(--yellow);">${a.privateKeyWIF}</span>
                                  <div style="display:flex;gap:4px;margin-top:4px;flex-wrap:wrap;">
                                    <button class="copy-btn" data-copy="${a.privateKeyWIF}">copy</button>
                                    <span class="row-qr-slot-wif"></span>
                                  </div>
                                </td>
                              </tr>`,
                              )
                              .join("")}
                          </tbody>
                        </table>
                      </div>
                    </div>`;

        resultsDiv
          .querySelectorAll(".copy-btn[data-copy]")
          .forEach((btn) =>
            btn.addEventListener("click", () =>
              copyText(btn.dataset.copy, btn),
            ),
          );

        const rows = resultsDiv.querySelectorAll("tbody tr");
        rows.forEach((row, i) => {
          const a = addresses[i];
          const addrSlot = row.querySelector(".row-qr-slot-addr");
          const wifSlot = row.querySelector(".row-qr-slot-wif");
          const addrBtn = createInlineQRButton(a.address, "Address QR", false);
          addrSlot.appendChild(addrBtn);
          const wifBtn = createInlineQRButton(
            a.privateKeyWIF,
            "WIF Key Private",
            true,
          );
          wifSlot.appendChild(wifBtn);
        });

        toast(`${count} addresses derived`, "success");
      } catch (e) {
        resultsDiv.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text"><strong>error</strong> ${esc(e.message)}</div></div>`;
      }
    }
    importBtn.disabled = false;
  });

  document
    .getElementById("verify-mnemonic")
    .addEventListener("input", async (e) => {
      const val = e.target.value.trim(),
        result = document.getElementById("verify-result");
      if (!val) {
        result.innerHTML = "";
        return;
      }
      const words = val.split(/\s+/);
      if (words.length < 12) {
        result.innerHTML = `<div class="text-dim small">Enter at least 12 words (${words.length}/12+)</div>`;
        return;
      }
      const valid = await validateMnemonic(val);
      if (valid)
        result.innerHTML = `<div class="alert success"><div class="alert-text"><strong>Valid BIP39 mnemonic</strong> - ${words.length} words, checksum correct.</div></div>`;
      else
        result.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text"><strong>Invalid mnemonic</strong> - checksum failed. Possible causes: typo, wrong word order, or not a valid BIP39 phrase.</div></div>`;
    });

  document.getElementById("import-copy-btn").addEventListener("click", () => {
    const mnemonic = getImportMnemonic();
    const words = mnemonic.split(" ").filter(Boolean);

    if (words.length !== importWordCount) {
      toast(
        `Seed phrase incomplete (${words.length}/${importWordCount})`,
        "warn",
      );
      return;
    }

    copyText(mnemonic, document.getElementById("import-copy-btn"));
  });

  document.getElementById("bip85-app").addEventListener("change", () => {
    const app = document.getElementById("bip85-app").value;
    document.getElementById("bip85-word-count-group").style.display =
      app === "mnemonic" ? "block" : "none";
    document.getElementById("bip85-byte-group").style.display =
      app === "entropy" ? "block" : "none";
  });

  document.getElementById("bip85-word-count-group").style.display = "block";

  document
    .getElementById("bip85-derive-btn")
    .addEventListener("click", async () => {
      const resultsDiv = document.getElementById("bip85-results");
      const btn = document.getElementById("bip85-derive-btn");

      const mnemonic = getImportMnemonic();
      const words = mnemonic.split(" ").filter(Boolean);
      if (words.length !== importWordCount) {
        resultsDiv.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text">Seed phrase incomplete. Fill all ${importWordCount} words first.</div></div>`;
        return;
      }

      const passphrase = document.getElementById("hd-passphrase").value || "";
      const app = document.getElementById("bip85-app").value;
      const start = parseInt(document.getElementById("bip85-start").value, 10);
      const count = parseInt(document.getElementById("bip85-count").value, 10);
      const wordCount = parseInt(
        document.getElementById("bip85-word-count").value,
        10,
      );

      if (isNaN(start) || start < 0 || start > 2147483647) {
        resultsDiv.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text">Start index must be 0-2147483647.</div></div>`;
        return;
      }

      btn.disabled = true;
      resultsDiv.innerHTML = `<div class="loading-state"><div class="spinner"></div><div class="text-dim">Deriving BIP85 children<span class="loading-dots"></span></div></div>`;

      try {
        const seed = await mnemonicToSeed(mnemonic, passphrase);
        const results = [];

        for (let i = 0; i < count; i++) {
          const index = start + i;
          let value;
          if (app === "mnemonic") {
            value = await bip85Mnemonic(seed, index, wordCount);
          } else if (app === "xprv") {
            value = await bip85RootXprv(seed, index);
          } else if (app === "entropy") {
            const bytes = parseInt(
              document.getElementById("bip85-byte-count").value,
              10,
            );
            value = await bip85RawEntropy(seed, index, bytes);
          }
          results.push({
            index,
            value,
            path: bip85PathFor(
              app,
              index,
              wordCount,
              parseInt(document.getElementById("bip85-byte-count").value, 10),
            ),
          });
        }

        let tableHtml = `
      <div class="section">
        <div class="section-header"><span class="dot"></span>BIP85 Derived Items</div>
        <div class="section-body" style="padding:0;overflow-x:auto;">
          <table class="addr-table">
            <thead><tr><th>#</th><th>Derived Value</th></tr></thead>
            <tbody>
              ${results
                .map(
                  (r) => `
                <tr>
                  <td class="td-index">${r.index}</td>
                  <td class="td-addr">
                    <span style="word-break:break-all;">${esc(r.value)}</span>
                    <div style="font-size:10px;color:var(--text-muted);font-family:var(--font-mono);">path: ${esc(r.path)} (changing the byte count or word count changes the result)</div>
                    <div style="display:flex;gap:4px;margin-top:4px;flex-wrap:wrap;">
                      <button class="copy-btn" data-copy="${esc(r.value)}">copy</button>
                      <span class="row-qr-slot"></span>
                    </div>
                  </td>
                </tr>
              `,
                )
                .join("")}
            </tbody>
          </table>
        </div>
      </div>`;

        resultsDiv.innerHTML = tableHtml;

        resultsDiv.querySelectorAll(".copy-btn[data-copy]").forEach((btn) => {
          btn.addEventListener("click", () => copyText(btn.dataset.copy, btn));
        });

        const rows = resultsDiv.querySelectorAll("tbody tr");
        rows.forEach((row, i) => {
          const r = results[i];
          const qrSlot = row.querySelector(".row-qr-slot");
          const isPrivate = app === "xprv" || app === "mnemonic";
          const qrBtn = createInlineQRButton(
            r.value,
            isPrivate ? "PRIVATE" : "Value",
            isPrivate,
          );
          qrSlot.appendChild(qrBtn);
        });

        toast(`${count} BIP85 item(s) derived`, "success");
      } catch (e) {
        resultsDiv.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text"><strong>Error</strong> ${esc(e.message)}</div></div>`;
      } finally {
        btn.disabled = false;
      }
    });

  function updatePathPreview() {
    const walletType = document.getElementById("hd-wallet-type").value;
    const branch = document.getElementById("hd-branch").value;
    const account = document.getElementById("hd-account").value;
    const custom = document.getElementById("hd-custom-path").value.trim();
    const preview = document.getElementById("hd-custom-path-preview");
    const mismatchEl = document.getElementById("hd-path-mismatch-warn");
    const purpose =
      walletType === "LEGACY"
        ? "44'"
        : walletType === "SEGWIT"
          ? "49'"
          : walletType === "TAPROOT"
            ? "86'"
            : "84'";
    if (custom) {
      const base = custom.replace(/\/\d+$/, "");
      const tail = custom.match(/\/(\d+)$/);
      const startEl = document.getElementById("hd-start-index");
      const startVal = startEl ? parseInt(startEl.value || "0", 10) : 0;
      const s0 =
        tail && custom.split("/").length - 1 >= 5 && startVal === 0
          ? parseInt(tail[1], 10)
          : startVal;
      preview.textContent = `→ Will derive: ${base}/${s0}, ${base}/${s0 + 1}, ${base}/${s0 + 2}…`;
      preview.style.color = "var(--yellow)";
      const PURPOSE_MAP = {
        44: { type: "LEGACY", label: "Legacy (P2PKH)", btn: "LEGACY" },
        49: { type: "SEGWIT", label: "SegWit P2SH", btn: "SEGWIT" },
        84: {
          type: "NATIVE_SEGWIT",
          label: "Native SegWit",
          btn: "NATIVE_SEGWIT",
        },
        86: { type: "TAPROOT", label: "Taproot (P2TR)", btn: "TAPROOT" },
      };
      const TYPE_NAMES = {
        LEGACY: "Legacy (P2PKH)",
        SEGWIT: "SegWit P2SH",
        NATIVE_SEGWIT: "Native SegWit",
        TAPROOT: "Taproot (P2TR)",
      };
      const purposeMatch = custom.match(/^m\/(\d+)'?\//);
      const knownPurpose = purposeMatch ? PURPOSE_MAP[purposeMatch[1]] : null;
      if (knownPurpose && knownPurpose.type !== walletType) {
        mismatchEl.innerHTML = `Path <strong>m/${purposeMatch[1]}'…</strong> is conventionally <strong>${knownPurpose.label}</strong> - you have <strong>${TYPE_NAMES[walletType]}</strong> selected. <span id="mismatch-fix-btn" style="cursor:pointer;text-decoration:underline;color:var(--green);">[Switch to ${knownPurpose.label}]</span>`;
        mismatchEl.style.display = "block";
        requestAnimationFrame(() => {
          const fixBtn = document.getElementById("mismatch-fix-btn");
          if (fixBtn)
            fixBtn.addEventListener("click", () => {
              document.getElementById("hd-wallet-type").value =
                knownPurpose.btn;
              updatePathPreview();
            });
        });
      } else {
        mismatchEl.style.display = "none";
        mismatchEl.innerHTML = "";
      }
    } else {
      preview.textContent = `→ Will derive: m/${purpose}/0'/${account}'/${branch}/0, …/1, …/2…`;
      preview.style.color = "var(--text-muted)";
      mismatchEl.style.display = "none";
      mismatchEl.innerHTML = "";
    }
  }
  ["hd-wallet-type", "hd-branch", "hd-account"].forEach((id) =>
    document.getElementById(id).addEventListener("change", updatePathPreview),
  );
  document
    .getElementById("hd-custom-path")
    .addEventListener("input", updatePathPreview);
  document
    .getElementById("hd-start-index")
    .addEventListener("input", updatePathPreview);
  updatePathPreview();

  const PALETTE = [
    "#00ff41",
    "#00d4aa",
    "#f7931a",
    "#7c3aed",
    "#e8d44d",
    "#ff6b6b",
    "#4ecdc4",
    "#45b7d1",
    "#96ceb4",
    "#ffeaa7",
    "#dda0dd",
    "#98d8c8",
  ];

  function renderWordChips(matches) {
    const div = document.getElementById("wl-results");
    if (!matches.length) {
      div.innerHTML = `<div class="text-dim small">No matches.</div>`;
      return;
    }
    div.innerHTML = `<div style="font-size:11px;color:var(--text-muted);margin-bottom:8px;font-family:var(--font-mono);">${matches.length} result${matches.length !== 1 ? "s" : ""}</div>
                <div style="display:flex;flex-wrap:wrap;gap:6px;">
                  ${matches
                    .map(({ word, index }) => {
                      const bin = index.toString(2).padStart(11, "0");
                      return `<div style="display:flex;align-items:center;gap:6px;background:var(--bg2);border:1px solid var(--border2);border-radius:var(--radius);padding:5px 10px;cursor:default;" title="BIP39 word #${index + 1} = ${bin}">
                      <span style="font-size:10px;color:var(--text-muted);font-family:var(--font-mono);min-width:30px;text-align:right;">#${index + 1}</span>
                      <span style="font-family:var(--font-mono);color:var(--green);font-size:13px;font-weight:600;">${word}</span>
                      <span style="font-size:10px;color:var(--text-muted);font-family:var(--font-mono);">${bin}</span>
                    </div>`;
                    })
                    .join("")}
                </div>`;
  }
  document.getElementById("wl-prefix").addEventListener("input", (e) => {
    document.getElementById("wl-index").value = "";
    const q = e.target.value.trim().toLowerCase();
    if (!q) {
      document.getElementById("wl-results").innerHTML = "";
      return;
    }
    renderWordChips(
      WORDLIST.map((word, index) => ({ word, index })).filter(({ word }) =>
        word.startsWith(q),
      ),
    );
  });
  document.getElementById("wl-index").addEventListener("input", (e) => {
    document.getElementById("wl-prefix").value = "";
    const val = e.target.value.trim();
    if (val === "") {
      document.getElementById("wl-results").innerHTML = "";
      return;
    }
    const idx = parseInt(val) - 1;
    if (isNaN(idx) || idx < 0 || idx > 2047) {
      document.getElementById("wl-results").innerHTML =
        `<div class="text-dim small" style="color:var(--red);">Index must be 1-2048</div>`;
      return;
    }
    renderWordChips([{ word: WORDLIST[idx], index: idx }]);
  });

  function setInspTab(mode) {
    const isHex = mode === "hex";
    document.getElementById("insp-tab-hex").style.background = isHex
      ? "rgba(0,255,65,0.1)"
      : "transparent";
    document.getElementById("insp-tab-hex").style.color = isHex
      ? "var(--green)"
      : "var(--text-dim)";
    document.getElementById("insp-tab-words").style.background = !isHex
      ? "rgba(0,255,65,0.1)"
      : "transparent";
    document.getElementById("insp-tab-words").style.color = !isHex
      ? "var(--green)"
      : "var(--text-dim)";
    document
      .getElementById("insp-panel-hex")
      .classList.toggle("hidden", !isHex);
    document
      .getElementById("insp-panel-words")
      .classList.toggle("hidden", isHex);
  }

  document
    .getElementById("insp-tab-hex")
    .addEventListener("click", () => setInspTab("hex"));
  document
    .getElementById("insp-tab-words")
    .addEventListener("click", () => setInspTab("words"));

  function colouredBits(bits) {
    let html = `<div style="font-family:var(--font-mono);font-size:11px;line-height:2;word-break:break-all;">`;
    for (let i = 0; i < bits.length; i += 11) {
      const chunk = bits.slice(i, i + 11);
      const col = PALETTE[Math.floor(i / 11) % PALETTE.length];
      html += `<span style="color:${col};">${chunk}</span>`;
    }
    return html + "</div>";
  }
  function iRow(label, content) {
    return `<div style="margin-bottom:14px;"><div style="font-size:10px;color:var(--text-muted);font-family:var(--font-mono);letter-spacing:1px;text-transform:uppercase;margin-bottom:4px;">${label}</div>${content}</div>`;
  }

  async function runHexInspect() {
    const raw = document
      .getElementById("insp-hex")
      .value.trim()
      .replace(/\s/g, "")
      .toLowerCase();
    const out = document.getElementById("insp-hex-out");

    if (!raw) {
      out.innerHTML = "";
      return;
    }

    if (!/^[0-9a-f]+$/.test(raw)) {
      out.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text">Invalid hex - only 0-9 and a-f</div></div>`;
      return;
    }

    if (raw.length !== 32 && raw.length !== 64) {
      out.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text">Need 32 hex chars (128-bit / 12 words) or 64 hex chars (256-bit / 24 words). Got ${raw.length}.</div></div>`;
      return;
    }

    const entBytes = hexToBytes(raw);
    const csFull = await sha256(entBytes);
    const entBits = Array.from(entBytes)
      .map((b) => b.toString(2).padStart(8, "0"))
      .join("");

    const csLen = entBytes.length / 4;
    const csBits = csFull[0].toString(2).padStart(8, "0").slice(0, csLen);
    const allBits = entBits + csBits;
    const wordCount = allBits.length / 11;
    const indices = [];
    for (let i = 0; i < allBits.length; i += 11)
      indices.push(parseInt(allBits.slice(i, i + 11), 2));
    const words = indices.map((i) => WORDLIST[i]);
    let html = `<div style="background:var(--bg2);border:1px solid var(--border2);border-radius:var(--radius);padding:16px;">`;
    html += iRow(
      `Step 1 - Entropy (${entBytes.length} bytes = ${entBytes.length * 8} bits)`,
      `<div style="font-family:var(--font-mono);font-size:12px;color:var(--green);word-break:break-all;">${raw.toUpperCase()}</div>`,
    );
    html += iRow(
      `Step 2 - Entropy bits (${entBits.length} bits) coloured in 11-bit groups`,
      colouredBits(entBits),
    );
    html += iRow(
      `Step 3 - SHA-256(entropy) - first ${csLen} bits used as checksum`,
      `<div style="font-family:var(--font-mono);font-size:11px;line-height:1.8;"><span style="color:var(--text-muted);">Full hash:  </span><span style="color:var(--text-dim);">${bytesToHex(csFull).toUpperCase()}</span><br><span style="color:var(--text-muted);">Used bits:  </span><span style="color:var(--yellow);">${csBits}</span></div>`,
    );
    html += iRow(
      `Step 4 - All bits = entropy ‖ checksum (${allBits.length} bits = ${wordCount} × 11)`,
      colouredBits(allBits),
    );
    html += iRow(
      `Step 5 - 11-bit chunks → index → BIP39 word`,
      `<div style="overflow-x:auto;"><table style="border-collapse:collapse;width:100%;"><thead><tr><th style="padding:4px 8px;font-family:var(--font-mono);font-size:10px;color:var(--text-muted);text-align:left;border-bottom:1px solid var(--border);">#</th><th style="padding:4px 8px;font-family:var(--font-mono);font-size:10px;color:var(--text-muted);text-align:left;border-bottom:1px solid var(--border);">11 bits</th><th style="padding:4px 8px;font-family:var(--font-mono);font-size:10px;color:var(--text-muted);text-align:left;border-bottom:1px solid var(--border);">decimal (word #)</th><th style="padding:4px 8px;font-family:var(--font-mono);font-size:10px;color:var(--text-muted);text-align:left;border-bottom:1px solid var(--border);">word</th></tr></thead><tbody>${indices
        .map((idx, i) => {
          const chunk = allBits.slice(i * 11, (i + 1) * 11);
          const col = PALETTE[i % PALETTE.length];
          return `<tr><td style="padding:3px 8px;font-family:var(--font-mono);font-size:11px;color:var(--text-muted);">${i + 1}</td><td style="padding:3px 8px;font-family:var(--font-mono);font-size:11px;color:${col};">${chunk}</td><td style="padding:3px 8px;font-family:var(--font-mono);font-size:11px;color:var(--text-dim);">${idx} <span style="color:var(--text-muted);">→ (#${idx + 1})</span></td><td style="padding:3px 8px;font-family:var(--font-mono);font-size:13px;color:${col};font-weight:600;">${WORDLIST[idx]}</td></tr>`;
        })
        .join("")}</tbody></table></div>`,
    );
    html += iRow(
      `Result - ${wordCount}-word BIP39 mnemonic`,
      `<div style="display:flex;align-items:center;gap:10px;margin-bottom:8px;"><button class="copy-btn insp-copy-all" data-copy="${words.join(" ")}" style="font-size:11px;padding:4px 12px;">⎘ copy all ${wordCount} words</button></div><div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:4px;">${words.map((w, i) => `<span style="background:var(--bg3);border:1px solid var(--border2);border-radius:var(--radius);padding:4px 10px;font-family:var(--font-mono);font-size:13px;color:${PALETTE[i % PALETTE.length]};font-weight:600;display:flex;align-items:center;gap:6px;cursor:pointer;" class="insp-word-chip" data-copy="${w}"><span style="color:var(--text-muted);font-size:10px;">${i + 1}</span>${w}</span>`).join("")}</div>`,
    );
    html += "</div>";
    out.innerHTML = html;
    out
      .querySelectorAll(".insp-copy-all,.insp-word-chip")
      .forEach((el) =>
        el.addEventListener("click", () => copyText(el.dataset.copy, el)),
      );
  }

  document
    .getElementById("insp-hex-run")
    .addEventListener("click", runHexInspect);
  document.getElementById("insp-hex").addEventListener("keydown", (e) => {
    if (e.key === "Enter") runHexInspect();
  });

  document.getElementById("insp-hex-rand").addEventListener("click", () => {
    document.getElementById("insp-hex").value = bytesToHex(
      crypto.getRandomValues(new Uint8Array(16)),
    );
    runHexInspect();
  });

  async function runWordsInspect() {
    const raw = document
      .getElementById("insp-words")
      .value.trim()
      .toLowerCase();
    const out = document.getElementById("insp-words-out");

    if (!raw) {
      out.innerHTML = "";
      return;
    }

    const words = raw.split(/\s+/).filter((w) => w);
    if (words.length !== 12 && words.length !== 24) {
      out.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text">Need exactly 12 or 24 words. Got ${words.length}.</div></div>`;
      return;
    }

    const unknown = words.filter((w) => !WORDLIST.includes(w));
    if (unknown.length) {
      out.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text">Unknown words: <strong>${esc(unknown.join(", "))}</strong> - check spelling.</div></div>`;
      return;
    }

    const allBits = words
      .map((w) => WORDLIST.indexOf(w).toString(2).padStart(11, "0"))
      .join("");
    const entBitLen = Math.floor(allBits.length / 33) * 32;
    const entBits = allBits.slice(0, entBitLen),
      storedCS = allBits.slice(entBitLen);
    const entBytes = new Uint8Array(
      entBits.match(/.{8}/g).map((b) => parseInt(b, 2)),
    );
    const entHex = bytesToHex(entBytes);
    const csFull = await sha256(entBytes);
    const csLen = entBytes.length / 4;
    const computedCS = csFull[0].toString(2).padStart(8, "0").slice(0, csLen);
    const valid = computedCS === storedCS;
    let html = `<div style="background:var(--bg2);border:1px solid var(--border${valid ? "2" : ""});${valid ? "" : "border-color:var(--red);"}border-radius:var(--radius);padding:16px;">`;
    html += iRow(
      "Step 1 - Word indices",
      `<div style="display:flex;flex-wrap:wrap;gap:4px;">${words
        .map((w, i) => {
          const idx = WORDLIST.indexOf(w);
          const col = PALETTE[i % PALETTE.length];
          return `<span style="background:var(--bg3);border:1px solid var(--border);border-radius:var(--radius);padding:3px 8px;font-family:var(--font-mono);font-size:11px;"><span style="color:var(--text-muted);">${i + 1} </span><span style="color:${col};font-weight:600;">${w}</span><span style="color:var(--text-muted);"> #${idx + 1}</span></span>`;
        })
        .join("")}</div>`,
    );
    html += iRow(
      "Step 2 - All bits (11 bits per word, coloured by word)",
      colouredBits(allBits),
    );
    html += iRow(
      `Step 3 - Split: ${entBitLen} entropy bits + ${storedCS.length} checksum bits`,
      `<div style="font-family:var(--font-mono);font-size:11px;line-height:2;word-break:break-all;"><span style="color:var(--green);">${entBits}</span><span style="color:var(--yellow);border:1px solid var(--yellow);border-radius:2px;padding:0 3px;margin-left:4px;">${storedCS}</span></div>`,
    );
    html += iRow(
      "Step 4 - Entropy as hex",
      `<div style="font-family:var(--font-mono);font-size:12px;color:var(--green);word-break:break-all;">${entHex.toUpperCase()}</div>`,
    );
    html += iRow(
      "Step 5 - Checksum verification",
      `<div style="font-family:var(--font-mono);font-size:11px;line-height:2;"><div>Stored checksum:   <span style="color:var(--yellow);">${storedCS}</span></div><div>SHA-256 computed:  <span style="color:var(--yellow);">${computedCS}</span></div><div style="margin-top:4px;font-size:13px;color:${valid ? "var(--green)" : "var(--red)"};">${valid ? "✓ VALID - checksums match" : "✗ INVALID - checksums differ (word typo or wrong order)"}</div></div>`,
    );
    html += "</div>";
    out.innerHTML = html;
  }
  document
    .getElementById("insp-words-run")
    .addEventListener("click", runWordsInspect);

  function setKcTab(mode) {
    ["hex", "wif", "addr"].forEach((m) => {
      const on = m === mode;
      document.getElementById(`kc-tab-${m}`).style.background = on
        ? "rgba(0,255,65,0.1)"
        : "transparent";
      document.getElementById(`kc-tab-${m}`).style.color = on
        ? "var(--green)"
        : "var(--text-dim)";
      document.getElementById(`kc-panel-${m}`).classList.toggle("hidden", !on);
    });
  }

  document
    .getElementById("kc-tab-hex")
    .addEventListener("click", () => setKcTab("hex"));
  document
    .getElementById("kc-tab-wif")
    .addEventListener("click", () => setKcTab("wif"));
  document
    .getElementById("kc-tab-addr")
    .addEventListener("click", () => setKcTab("addr"));

  function kcRow(label, value, col = "var(--green)") {
    const safe = esc(value);
    return `<div style="margin-bottom:10px;">
                <div style="font-size:10px;color:var(--text-muted);font-family:var(--font-mono);letter-spacing:1px;text-transform:uppercase;margin-bottom:3px;">${label}</div>
                <div style="display:flex;align-items:flex-start;gap:8px;flex-wrap:wrap;">
                  <span style="font-family:var(--font-mono);font-size:12px;color:${col};word-break:break-all;flex:1;">${safe}</span>
                  <button class="copy-btn" data-copy="${esc(value)}" style="flex-shrink:0;">copy</button>
                </div>
              </div>`;
  }

  document.getElementById("kc-hex-run").addEventListener("click", async () => {
    const raw = document
      .getElementById("kc-hex-in")
      .value.trim()
      .replace(/\s/g, "");
    const out = document.getElementById("kc-hex-out");
    if (!raw) {
      out.innerHTML = "";
      return;
    }
    if (!/^[0-9a-fA-F]{64}$/.test(raw)) {
      out.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text">need exactly 64 hex characters (32 bytes), Got ${raw.length}</div></div>`;
      return;
    }
    try {
      const N_MAX =
        0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
      const privBI = bytesToBigInt(hexToBytes(raw));
      if (privBI === 0n || privBI >= N_MAX) {
        out.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text">key is outside valid secp256k1 range (1 to N-1)</div></div>`;
        return;
      }

      const wifC = await privateKeyToWIF(privBI, true);
      const wifU = await privateKeyToWIF(privBI, false);
      const pubC = privateKeyToPublicKey(privBI, true);
      const pubU = privateKeyToPublicKey(privBI, false);
      const addrNsw = await pubKeyToNativeSegwit(pubC);
      const addrSw = await pubKeyToSegwit(pubC);
      const addrLgC = await pubKeyToLegacy(pubC);
      const addrLgU = await pubKeyToLegacy(pubU);
      const addrTaproot = await pubKeyToTaproot(pubC);

      out.innerHTML = `<div style="background:var(--bg2);border:1px solid var(--border2);border-radius:var(--radius);padding:16px;">
                  ${kcRow("WIF - compressed (most wallets use this)", wifC, "var(--green)")}
                  ${kcRow("WIF - uncompressed (legacy only)", wifU, "var(--text-dim)")}
                  ${kcRow("Public key - compressed 33 bytes", bytesToHex(pubC).toUpperCase(), "var(--green-dim)")}
                  ${kcRow("Public key - uncompressed 65 bytes", bytesToHex(pubU).toUpperCase(), "var(--text-muted)")}
                  <div style="margin-top:14px;padding-top:12px;border-top:1px solid var(--border);">
                    <div style="font-size:10px;color:var(--text-muted);font-family:var(--font-mono);letter-spacing:1px;text-transform:uppercase;margin-bottom:10px;">Derived addresses (from compressed pubkey)</div>
                    ${kcRow("Native SegWit  bc1q...  (lowest fees, modern)", addrNsw, "var(--green)")}
                    ${kcRow("SegWit P2SH    3...     (compatible)", addrSw, "var(--green-dim)")}
                    ${kcRow("Legacy         1...     (compressed pubkey)", addrLgC, "var(--text-dim)")}
                    ${kcRow("Legacy         1...     (uncompressed pubkey)", addrLgU, "var(--text-muted)")}
                    ${kcRow("Taproot      bc1p...   (modern, lowest fees)", addrTaproot, "var(--orange)")}
                  </div>
                </div>`;
      out
        .querySelectorAll(".copy-btn")
        .forEach((btn) =>
          btn.addEventListener("click", () => copyText(btn.dataset.copy, btn)),
        );
    } catch (e) {
      out.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text">${esc(e.message)}</div></div>`;
    }
  });

  document.getElementById("kc-wif-run").addEventListener("click", async () => {
    const wif = document.getElementById("kc-wif-in").value.trim();
    const out = document.getElementById("kc-wif-out");
    if (!wif) {
      out.innerHTML = "";
      return;
    }
    try {
      const decoded = base58Decode(wif);
      if (decoded.length !== 37 && decoded.length !== 38)
        throw new Error(
          `WIF decoded to unexpected length: ${decoded.length} bytes`,
        );
      if (decoded[0] !== 0x80)
        throw new Error(
          "not a Bitcoin mainnet WIF key (expected version byte 0x80)",
        );
      const payload = decoded.slice(0, decoded.length - 4);
      const storedCS = decoded.slice(-4);
      const computedCS = (await sha256d(payload)).slice(0, 4);
      for (let i = 0; i < 4; i++)
        if (storedCS[i] !== computedCS[i])
          throw new Error(
            "WIF checksum invalid - key may be corrupted or mistyped",
          );
      const keyBytes = decoded.slice(1, 33);
      const privBI = bytesToBigInt(keyBytes);
      const pubC = privateKeyToPublicKey(privBI, true);
      const hexKey = bytesToHex(keyBytes).toUpperCase();
      const addrNsw = await pubKeyToNativeSegwit(pubC);
      const addrSw = await pubKeyToSegwit(pubC);
      const addrLg = await pubKeyToLegacy(pubC);
      const addrTaproot = await pubKeyToTaproot(pubC);

      out.innerHTML = `<div style="background:var(--bg2);border:1px solid var(--border2);border-radius:var(--radius);padding:16px;">
                  ${kcRow("Private key hex", hexKey, "var(--green)")}
                  ${kcRow("Public key (compressed)", bytesToHex(pubC).toUpperCase(), "var(--green-dim)")}
                  <div style="margin-top:14px;padding-top:12px;border-top:1px solid var(--border);">
                    <div style="font-size:10px;color:var(--text-muted);font-family:var(--font-mono);letter-spacing:1px;text-transform:uppercase;margin-bottom:10px;">Addresses</div>
                    ${kcRow("Native SegWit  bc1q...", addrNsw, "var(--green)")}
                    ${kcRow("SegWit P2SH    3...", addrSw, "var(--green-dim)")}
                    ${kcRow("Legacy         1...", addrLg, "var(--text-dim)")}
                    ${kcRow("Taproot      bc1p...", addrTaproot, "var(--orange)")}
                  </div>
                </div>`;
      out
        .querySelectorAll(".copy-btn")
        .forEach((btn) =>
          btn.addEventListener("click", () => copyText(btn.dataset.copy, btn)),
        );
    } catch (e) {
      out.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text">${esc(e.message)}</div></div>`;
    }
  });

  document.getElementById("kc-addr-in").addEventListener("input", async (e) => {
    const addr = e.target.value.trim();
    const out = document.getElementById("kc-addr-out");
    if (!addr) {
      out.innerHTML = "";
      return;
    }
    const result = await validateBitcoinAddress(addr);
    if (result.valid) {
      out.innerHTML = `<div class="alert success">
      <div class="alert-text">
        <strong>Valid Bitcoin address - ${esc(result.type)}</strong><br>
        <span style="font-family:var(--font-mono);font-size:11px;word-break:break-all;">${esc(addr)}</span><br>
        <span style="font-size:11px;color:var(--text-dim);">${esc(result.note)}</span>
      </div>
    </div>`;
    } else {
      out.innerHTML = `<div class="alert danger">
      <span class="alert-icon">✗</span>
      <div class="alert-text">
        <strong>Invalid address</strong><br>
        <span style="font-size:11px;">${esc(result.reason)}</span>
      </div>
    </div>`;
    }
  });

  function updateWatchOnlyAddressTypeUI(keyType) {
    const group = document.getElementById("watch-only-addr-type-group");
    const select = document.getElementById("watch-only-addr-type");

    if (keyType === "zpub") {
      group.style.display = "none";
    } else if (keyType === "ypub") {
      group.style.display = "none";
    } else {
      group.style.display = "block";
      select.disabled = false;
    }
  }

  document
    .getElementById("watch-only-derive-btn")
    .addEventListener("click", async () => {
      const extPubStr = document
        .getElementById("watch-only-extpub")
        .value.trim();
      const resultsDiv = document.getElementById("watch-only-results");
      const btn = document.getElementById("watch-only-derive-btn");

      if (!extPubStr) {
        resultsDiv.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text">Paste an extended public key first.</div></div>`;
        return;
      }

      btn.disabled = true;
      resultsDiv.innerHTML = `<div class="loading-state"><div class="spinner"></div><div class="text-dim">Deriving addresses<span class="loading-dots"></span></div></div>`;

      try {
        const extKey = await decodeExtendedPublicKey(extPubStr);

        let walletType;
        if (extKey.type === "zpub") {
          walletType = "NATIVE_SEGWIT";
        } else if (extKey.type === "ypub") {
          walletType = "SEGWIT";
        } else if (extKey.type === "xpub") {
          walletType = document.getElementById("watch-only-addr-type").value;
        }

        const branch = parseInt(
          document.getElementById("watch-only-branch").value,
          10,
        );
        const startIndex = parseInt(
          document.getElementById("watch-only-start").value,
          10,
        );
        const count = parseInt(
          document.getElementById("watch-only-count").value,
          10,
        );

        if (isNaN(branch) || branch < 0 || branch > 1)
          throw new Error("Branch must be 0 or 1");
        if (isNaN(startIndex) || startIndex < 0)
          throw new Error("Start index must be >= 0");
        if (isNaN(count) || count < 1 || count > 100)
          throw new Error("Count must be 1-100");

        const addresses = [];

        for (let i = 0; i < count; i++) {
          const index = startIndex + i;
          const relativePath = `${branch}/${index}`;
          const pubKey = await derivePublicPath(extKey, relativePath);
          const address = await pubKeyToAddressByType(pubKey, walletType);
          addresses.push({ index, branch, path: relativePath, address });
        }

        const typeLabel =
          {
            zpub: "zpub → Native SegWit",
            ypub: "ypub → Nested SegWit",
            xpub: `xpub → ${walletType}`,
          }[extKey.type] || extKey.type;

        let tableHtml = `
        <div class="section">
          <div class="section-header"><span class="dot"></span>Derived Addresses (${typeLabel})</div>
          <div class="section-body" style="padding:0;overflow-x:auto;">
            <table class="addr-table">
              <thead><tr><th>#</th><th>Relative Path</th><th>Address</th></tr></thead>
              <tbody>
                ${addresses
                  .map(
                    (a) => `
                  <tr>
                    <td class="td-index">${a.index}</td>
                    <td class="td-path">m/.../${a.path}</td>
                    <td class="td-addr">
                      <span style="word-break:break-all;">${a.address}</span>
                      <div style="display:flex;gap:4px;margin-top:4px;flex-wrap:wrap;">
                        <button class="copy-btn" data-copy="${a.address}">copy</button>
                        <span class="row-qr-slot-addr"></span>
                      </div>
                    </td>
                  </tr>`,
                  )
                  .join("")}
              </tbody>
            </table>
          </div>
        </div>`;

        resultsDiv.innerHTML = tableHtml;

        resultsDiv.querySelectorAll(".copy-btn[data-copy]").forEach((btn) => {
          btn.addEventListener("click", () => copyText(btn.dataset.copy, btn));
        });

        const rows = resultsDiv.querySelectorAll("tbody tr");

        rows.forEach((row, i) => {
          const a = addresses[i];
          const qrSlot = row.querySelector(".row-qr-slot-addr");
          const qrBtn = createInlineQRButton(a.address, "Address QR", false);
          qrSlot.appendChild(qrBtn);
        });

        toast(`${count} addresses derived`, "success");
      } catch (e) {
        resultsDiv.innerHTML = `<div class="alert danger"><span class="alert-icon">✗</span><div class="alert-text"><strong>Error</strong> ${esc(e.message)}</div></div>`;
      } finally {
        btn.disabled = false;
      }
    });

  document
    .getElementById("watch-only-extpub")
    .addEventListener("input", async (e) => {
      const val = e.target.value.trim();
      if (!val) {
        document.getElementById("watch-only-addr-type-group").style.display =
          "block";
        return;
      }
      try {
        const extKey = await decodeExtendedPublicKey(val);
        updateWatchOnlyAddressTypeUI(extKey.type);
      } catch (_) {
        document.getElementById("watch-only-addr-type-group").style.display =
          "block";
      }
    });
  const SECP256K1_N =
    0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

  let pkvBits = new Array(256).fill(false);

  function pkvBitsToHex() {
    const bytes = new Uint8Array(32);
    for (let i = 0; i < 256; i++) {
      if (pkvBits[i]) bytes[Math.floor(i / 8)] |= 1 << (7 - (i % 8));
    }
    return bytesToHex(bytes);
  }

  function pkvHexToBits(hex) {
    const bytes = hexToBytes(hex.padStart(64, "0").slice(0, 64));
    for (let i = 0; i < 256; i++) {
      pkvBits[i] = !!((bytes[Math.floor(i / 8)] >> (7 - (i % 8))) & 1);
    }
  }

  function pkvRender() {
    const hex = pkvBitsToHex();
    const bigint = bytesToBigInt(hexToBytes(hex));
    const binaryStr = pkvBits.map((b) => (b ? "1" : "0")).join("");

    const cells = document.getElementById("pkv-grid").children;
    for (let i = 0; i < 256; i++) {
      const cell = cells[i];
      const isOne = pkvBits[i];
      cell.textContent = isOne ? "1" : "0";
      cell.style.background = isOne ? "rgba(0,255,65,0.25)" : "var(--bg3)";
      cell.style.color = isOne ? "var(--green)" : "var(--text-muted)";
      cell.style.borderColor = isOne ? "rgba(0,255,65,0.4)" : "var(--border)";
    }

    const oneCount = pkvBits.filter(Boolean).length;
    document.getElementById("pkv-bit-count").textContent =
      `${oneCount} of 256 bits set`;

    const binEl = document.getElementById("pkv-binary");
    binEl.innerHTML = Array.from({ length: 32 }, (_, byteIdx) => {
      const chunk = binaryStr.slice(byteIdx * 8, byteIdx * 8 + 8);
      const col = byteIdx % 2 === 0 ? "var(--green)" : "rgba(0,255,65,0.5)";
      return `<span style="color:${col};margin-right:3px;">${chunk}</span>`;
    }).join("");

    const hexEl = document.getElementById("pkv-hex");
    if (document.activeElement !== hexEl) {
      hexEl.value = hex;
    }

    const decEl = document.getElementById("pkv-decimal");

    if (document.activeElement !== decEl) {
      decEl.value = bigint.toString();
    }

    const statusEl = document.getElementById("pkv-range-status");

    if (bigint === 0n) {
      statusEl.innerHTML = `<span style="color:var(--red);">ZERO - not a valid private key (must be ≥ 1)</span>`;
    } else if (bigint >= SECP256K1_N) {
      statusEl.innerHTML = `<span style="color:var(--red);">TOO LARGE - exceeds curve order N, not a valid private key</span>`;
    } else {
      const pct = Number((bigint * 10000n) / SECP256K1_N) / 100;
      statusEl.innerHTML = `<span style="color:var(--green);">✓ VALID private key &nbsp;-&nbsp; at ${pct.toFixed(4)}% of the valid range</span>`;
    }
  }

  function pkvBuildGrid() {
    const grid = document.getElementById("pkv-grid");
    grid.innerHTML = "";
    for (let i = 0; i < 256; i++) {
      const cell = document.createElement("div");
      cell.style.cssText = `
            aspect-ratio:1;display:flex;align-items:center;justify-content:center;
            border:1px solid var(--border);border-radius:2px;cursor:pointer;
            font-family:var(--font-mono);font-size:9px;font-weight:600;
            transition:background 0.08s,color 0.08s;
          `;
      cell.dataset.bit = i;
      cell.addEventListener("click", () => {
        pkvBits[i] = !pkvBits[i];
        pkvRender();
      });
      grid.appendChild(cell);
    }
  }

  document.getElementById("pkv-random").addEventListener("click", () => {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    pkvHexToBits(bytesToHex(bytes));
    pkvRender();
  });

  document.getElementById("pkv-reset").addEventListener("click", () => {
    pkvBits.fill(false);
    pkvRender();
  });

  document.getElementById("pkv-hex").addEventListener("input", (e) => {
    const raw = e.target.value.trim().replace(/\s/g, "").toLowerCase();
    if (/^[0-9a-f]{1,64}$/.test(raw)) {
      pkvHexToBits(raw);
      pkvRender();
    }
  });

  document.getElementById("pkv-hex-copy").addEventListener("click", () => {
    copyText(pkvBitsToHex(), document.getElementById("pkv-hex-copy"));
  });

  document.getElementById("pkv-dec-copy").addEventListener("click", () => {
    const bigint = bytesToBigInt(hexToBytes(pkvBitsToHex()));
    copyText(bigint.toString(), document.getElementById("pkv-dec-copy"));
  });

  document.getElementById("pkv-decimal").addEventListener("input", (e) => {
    const raw = e.target.value.trim();
    if (!raw) return;
    if (!/^\d+$/.test(raw)) return;
    try {
      const n = BigInt(raw);
      if (n < 0n) return;
      const hex = n.toString(16).padStart(64, "0").slice(-64);
      pkvHexToBits(hex);
      pkvRender();
    } catch (_) {}
  });

  pkvBuildGrid();
  pkvRender();

  const KAT_PASS = "✅",
    KAT_FAIL = "❌";
  let katBanner = document.createElement("div");
  katBanner.id = "kat-banner";
  katBanner.style.cssText = `
  margin: 12px 20px; padding: 12px 16px;
  border-radius: 4px; font-family: var(--font-mono);
  font-size: 14px; font-weight: bold; text-align: center;
`;
  document.body.prepend(katBanner);

  async function runKAT() {
    const results = [];

    const entropy128 = hexToBytes("00000000000000000000000000000000");
    const mnemonic128 = await entropyToMnemonic(entropy128);
    const expected128 =
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    results.push({
      name: "BIP39 128-bit → 12 words",
      pass: mnemonic128 === expected128,
      msg: mnemonic128 === expected128 ? "OK" : `got "${mnemonic128}"`,
    });

    const entropy256 = hexToBytes(
      "0000000000000000000000000000000000000000000000000000000000000000",
    );
    const mnemonic256 = await entropyToMnemonic(entropy256);
    const expected256 =
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    results.push({
      name: "BIP39 256-bit → 24 words",
      pass: mnemonic256 === expected256,
      msg: mnemonic256 === expected256 ? "OK" : `got "${mnemonic256}"`,
    });

    const seed1 = hexToBytes("000102030405060708090a0b0c0d0e0f");
    const master = await deriveBIP32Node(seed1, "m");
    const expectedMasterPriv =
      "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35";
    const expectedMasterPub =
      "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2";
    results.push({
      name: "BIP32 master key (vector 1)",
      pass:
        bytesToHex(master.privateKey) === expectedMasterPriv &&
        bytesToHex(master.publicKey) === expectedMasterPub,
      msg:
        bytesToHex(master.privateKey) === expectedMasterPriv
          ? "OK"
          : "mismatch",
    });

    const path1Deep = "m/0'/1/2'/2/1000000000";
    const node1Deep = await deriveBIP32Node(seed1, path1Deep);
    const expectedDeepPriv =
      "471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8";
    const expectedDeepPub =
      "022a471424da5e657499d1ff51cb43c47481a03b1e77f951fe64cec9f5a48f7011";
    results.push({
      name: "BIP32 vector 1 deep chain (m/0'/1/2'/2/1000000000) via deriveBIP32Node",
      pass:
        bytesToHex(node1Deep.privateKey) === expectedDeepPriv &&
        bytesToHex(node1Deep.publicKey) === expectedDeepPub,
      msg:
        bytesToHex(node1Deep.privateKey) === expectedDeepPriv
          ? "OK"
          : "mismatch",
    });

    const node1DeepAlt = await derivePath(seed1, path1Deep);
    results.push({
      name: "BIP32 vector 1 deep chain via derivePath() – cross-check",
      pass:
        bytesToHex(node1DeepAlt.key) === expectedDeepPriv &&
        bytesToHex(privateKeyToPublicKey(bytesToBigInt(node1DeepAlt.key))) ===
          expectedDeepPub,
      msg:
        bytesToHex(node1DeepAlt.key) === expectedDeepPriv ? "OK" : "mismatch",
    });

    const seed2 = hexToBytes(
      "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
    );
    const path2 = "m/0/2147483647'/1/2147483646'/2";
    const node2 = await deriveBIP32Node(seed2, path2);
    const expectedNode2Priv =
      "bb7d39bdb83ecf58f2fd82b6d918341cbef428661ef01ab97c28a4842125ac23";
    results.push({
      name: "BIP32 vector 2 (m/0/2147483647'/1/2147483646'/2)",
      pass: bytesToHex(node2.privateKey) === expectedNode2Priv,
      msg:
        bytesToHex(node2.privateKey) === expectedNode2Priv ? "OK" : "mismatch",
    });

    const officialXprv =
      "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb";
    const decoded = base58Decode(officialXprv);
    let bip85Key = decoded.slice(46, 78);
    let bip85CC = decoded.slice(13, 45);
    for (const part of ["83696968'", "39'", "0'", "12'", "0'"]) {
      const idx = parseInt(part) + 0x80000000;
      const child = await deriveChild(bip85Key, bip85CC, idx);
      bip85Key = child.key;
      bip85CC = child.chainCode;
    }
    const bip85Entropy = (
      await hmacSha512(new TextEncoder().encode("bip-entropy-from-k"), bip85Key)
    ).slice(0, 16);
    const bip85DerivedMnemonic = await entropyToMnemonic(bip85Entropy);
    const expectedBip85Mnemonic =
      "girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose";
    results.push({
      name: "BIP85 official vector (m/83696968'/39'/0'/12'/0')",
      pass: bip85DerivedMnemonic === expectedBip85Mnemonic,
      msg:
        bip85DerivedMnemonic === expectedBip85Mnemonic
          ? "OK"
          : `got "${bip85DerivedMnemonic}"`,
    });

    const enc7 = new TextEncoder();
    for (const [msg, expected] of [
      ["", "9c1185a5c5e9fc54612808977ee8f548b2258d31"],
      ["abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"],
      ["message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"],
    ]) {
      const got = bytesToHex(ripemd160(enc7.encode(msg)));
      results.push({
        name: `RIPEMD-160("${msg}")`,
        pass: got === expected,
        msg: got === expected ? "OK" : `got ${got}`,
      });
    }

    const stdMnemonic =
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const seedNoPass = bytesToHex(await mnemonicToSeed(stdMnemonic));
    results.push({
      name: "BIP39 seed derivation (no passphrase)",
      pass:
        seedNoPass ===
        "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4",
      msg: "OK",
    });
    const seedTrezor = bytesToHex(await mnemonicToSeed(stdMnemonic, "TREZOR"));
    results.push({
      name: "BIP39 seed derivation (passphrase 'TREZOR')",
      pass:
        seedTrezor ===
        "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
      msg: "OK",
    });

    const masterKeys1 = await getMasterExtendedKeys(seed1);
    results.push({
      name: "Extended key serialization (master xprv/xpub, vector 1)",
      pass:
        masterKeys1.masterXprv ===
          "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi" &&
        masterKeys1.masterXpub ===
          "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
      msg: "OK",
    });

    const stdSeed = await mnemonicToSeed(stdMnemonic);
    const addressVectors = [
      {
        type: "LEGACY",
        path: "m/44'/0'/0'/0/0",
        address: "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA",
        wif: "L4p2b9VAf8k5aUahF1JCJUzZkgNEAqLfq8DDdQiyAprQAKSbu8hf",
      },
      {
        type: "SEGWIT",
        path: "m/49'/0'/0'/0/0",
        address: "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf",
        wif: "KyvHbRLNXfXaHuZb3QRaeqA5wovkjg4RuUpFGCxdH5UWc1Foih9o",
      },
      {
        type: "NATIVE_SEGWIT",
        path: "m/84'/0'/0'/0/0",
        address: "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
        wif: "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d",
      },
      {
        type: "TAPROOT",
        path: "m/86'/0'/0'/0/0",
        address:
          "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
        wif: "KyRv5iFPHG7iB5E4CqvMzH3WFJVhbfYK4VY7XAedd9Ys69mEsPLQ",
      },
    ];
    for (const v of addressVectors) {
      const { key } = await derivePath(stdSeed, v.path);
      const privBig = bytesToBigInt(key);
      const pubKey = privateKeyToPublicKey(privBig);
      const addr =
        v.type === "LEGACY"
          ? await pubKeyToLegacy(pubKey)
          : v.type === "SEGWIT"
            ? await pubKeyToSegwit(pubKey)
            : v.type === "TAPROOT"
              ? await pubKeyToTaproot(pubKey)
              : await pubKeyToNativeSegwit(pubKey);
      const wif = await privateKeyToWIF(privBig, true);
      const pass = addr === v.address && wif === v.wif;
      results.push({
        name: `${v.type} address + WIF (${v.path})`,
        pass,
        msg: pass ? "OK" : `got addr=${addr} wif=${wif}`,
      });
    }

    const wordlistHash = bytesToHex(
      await sha256(new TextEncoder().encode(WORDLIST.join("\n"))),
    );
    results.push({
      name: "BIP39 English wordlist integrity (2048 words, SHA-256)",
      pass:
        WORDLIST.length === 2048 &&
        wordlistHash ===
          "187db04a869dd9bc7be80d21a86497d692c0db6abd3aa8cb6be5d618ff757fae",
      msg: "OK",
    });

    const validCheck = await validateMnemonic(stdMnemonic);
    const corrupted = stdMnemonic.split(" ");
    corrupted[corrupted.length - 1] = "zoo";
    const invalidCheck = await validateMnemonic(corrupted.join(" "));
    results.push({
      name: "validateMnemonic: accepts valid, rejects corrupted checksum",
      pass: validCheck === true && invalidCheck === false,
      msg:
        validCheck === true && invalidCheck === false
          ? "OK"
          : `valid=${validCheck} invalid=${invalidCheck}`,
    });

    const woPrivate = await generateWalletFromMnemonic(
      stdMnemonic,
      "",
      "NATIVE_SEGWIT",
      0,
      3,
    );
    const accInfo = await getAccountExtendedPublicInfo(
      stdSeed,
      "NATIVE_SEGWIT",
      0,
    );
    const extPub = await decodeExtendedPublicKey(
      accInfo.accountExtendedPublicKey,
    );
    const pubDerived = await derivePublicPath(extPub, "0/3");
    const woAddr = await pubKeyToNativeSegwit(pubDerived);
    results.push({
      name: "Watch-only (xpub) derivation matches private derivation",
      pass: woAddr === woPrivate.address,
      msg:
        woAddr === woPrivate.address
          ? "OK"
          : `private=${woPrivate.address} public=${woAddr}`,
    });

    const stdSeed14 = await mnemonicToSeed(stdMnemonic);
    const taprootVectors = [
      {
        path: "m/86'/0'/0'/0/0",
        address:
          "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
      },
      {
        path: "m/86'/0'/0'/0/1",
        address:
          "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh",
      },
    ];
    for (const v of taprootVectors) {
      const { key } = await derivePath(stdSeed14, v.path);
      const pubKey = privateKeyToPublicKey(bytesToBigInt(key));
      const addr = await pubKeyToTaproot(pubKey);
      results.push({
        name: `Taproot lift_x parity (${v.path})`,
        pass: addr === v.address,
        msg: addr === v.address ? "OK" : `got ${addr}`,
      });
    }

    const verifyVectors = [
      {
        fn: bech32Verify,
        addr: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        expect: true,
        name: "valid P2WPKH",
      },
      {
        fn: bech32Verify,
        addr: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
        expect: false,
        name: "invalid checksum",
      },
      {
        fn: bech32mVerify,
        addr: "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        expect: true,
        name: "valid P2TR",
      },
      {
        fn: bech32mVerify,
        addr: "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
        expect: false,
        name: "bech32 checksum on v1",
      },
      {
        fn: bech32mVerify,
        addr: "bc1pw5dgrnzv",
        expect: false,
        name: "1-byte v1 program",
      },
      {
        fn: bech32Verify,
        addr: "bc1qqqqsyqcyq5rqwzqfpg9scrgwx2m3uw",
        expect: false,
        name: "15-byte v0 program",
      },
    ];
    for (const v of verifyVectors) {
      const got = v.fn(v.addr);
      results.push({
        name: `bech32 verify: ${v.name}`,
        pass: got === v.expect,
        msg: got === v.expect ? "OK" : `expected ${v.expect}, got ${got}`,
      });
    }

    const masterKeys2 = await getMasterExtendedKeys(seed2);
    results.push({
      name: "Extended key serialization (master xprv/xpub, vector 2)",
      pass:
        masterKeys2.masterXprv ===
          "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U" &&
        masterKeys2.masterXpub ===
          "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB",
      msg: "OK",
    });

    function assert(label, got, expected) {
      const pass = got === expected;
      results.push({
        name: label,
        pass,
        msg: pass
          ? "OK"
          : `expected ${String(expected).slice(0, 120)}, got ${String(got).slice(0, 120)}`,
      });
    }
    function assertBool(label, value) {
      assert(label, value, true);
    }
    async function assertThrows(label, fn) {
      try {
        await fn();
        results.push({
          name: label,
          pass: false,
          msg: "expected throw, got success",
        });
      } catch {
        results.push({ name: label, pass: true, msg: "OK" });
      }
    }

    {
      const m1 = await generateMnemonicFromString("test-string-abc-123", 24);
      const m2 = await generateMnemonicFromString("test-string-abc-123", 24);
      const m3 = await generateMnemonicFromString("test-string-abc-124", 24);
      const m4 = await generateMnemonicFromString("TEST-STRING-ABC-123", 24);

      assertBool(
        "same string -> same 24-word mnemonic (run 1 = run 2)",
        m1 === m2,
      );
      assertBool("different string -> different mnemonic", m1 !== m3);
      assertBool("case-sensitive: uppercase ≠ lowercase", m1 !== m4);
      assert("24-word mnemonic word count", m1.split(" ").length, 24);

      const m5 = await generateMnemonicFromString("test-string-abc-123", 12);
      const m6 = await generateMnemonicFromString("test-string-abc-123", 12);
      assert("12-word mnemonic word count", m5.split(" ").length, 12);
      assertBool("same string -> same 12-word mnemonic", m5 === m6);
      assertBool("12-word ≠ 24-word from same string", m1 !== m5);

      assertBool("24-word passes BIP39 checksum", await validateMnemonic(m1));
      assertBool("12-word passes BIP39 checksum", await validateMnemonic(m5));
      assertBool(
        "uppercase variant passes BIP39 checksum",
        await validateMnemonic(m4),
      );
    }

    {
      const mEmoji1 = await generateMnemonicFromString("🔑🎲₿🔐💎", 12);
      const mEmoji2 = await generateMnemonicFromString("🔑🎲₿🔐💎", 12);
      assertBool("emoji string deterministic", mEmoji1 === mEmoji2);
      assertBool("emoji mnemonic BIP39 valid", await validateMnemonic(mEmoji1));

      const mCyrillic1 = await generateMnemonicFromString("привет мир", 12);
      const mCyrillic2 = await generateMnemonicFromString("привет мир", 12);
      assertBool("cyrillic string deterministic", mCyrillic1 === mCyrillic2);
      assertBool(
        "cyrillic mnemonic BIP39 valid",
        await validateMnemonic(mCyrillic1),
      );

      const mSpaced = await generateMnemonicFromString(
        " test-string-abc-123 ",
        12,
      );
      const mClean = await generateMnemonicFromString(
        "test-string-abc-123",
        12,
      );
      assertBool("leading/trailing space changes output", mSpaced !== mClean);
    }

    await assertThrows("empty string throws", () =>
      generateMnemonicFromString("", 12),
    );

    {
      const base =
        "my-very-long-and-random-passphrase-that-is-over-50-chars-total!!";
      const w0 = await generateMnemonicFromString(base + "\x000", 12);
      const w1 = await generateMnemonicFromString(base + "\x001", 12);
      const w2 = await generateMnemonicFromString(base + "\x002", 12);

      assertBool("nonce 0 ≠ nonce 1", w0 !== w1);
      assertBool("nonce 1 ≠ nonce 2", w1 !== w2);
      assertBool("nonce 0 ≠ nonce 2", w0 !== w2);

      const w0b = await generateMnemonicFromString(base + "\x000", 12);
      assertBool("nonce 0 deterministic across runs", w0 === w0b);
      assertBool("nonce 0 BIP39 valid", await validateMnemonic(w0));
      assertBool("nonce 1 BIP39 valid", await validateMnemonic(w1));
      assertBool("nonce 2 BIP39 valid", await validateMnemonic(w2));

      const collision1 = await generateMnemonicFromString("abc\x000", 12);
      const collision2 = await generateMnemonicFromString("ab\x000c", 12);
      assertBool(
        "null byte separator prevents prefix collision",
        collision1 !== collision2,
      );
    }

    {
      const str =
        "correct-horse-battery-staple-but-much-longer-than-50-characters!!";
      const mnemonic = await generateMnemonicFromString(str, 12);
      const w = await generateWalletFromMnemonic(mnemonic, "", "NATIVE_SEGWIT");
      const vr = await validateRoundTrip(w);

      assertBool("string-derived wallet round-trip valid", vr.valid);
      assertBool("address starts with bc1q", w.address.startsWith("bc1q"));

      const mnemonic2 = await generateMnemonicFromString(str, 12);
      const w2 = await generateWalletFromMnemonic(
        mnemonic2,
        "",
        "NATIVE_SEGWIT",
      );
      assertBool(
        "same string -> same address deterministically",
        w.address === w2.address,
      );
      assertBool(
        "same string -> same WIF deterministically",
        w.privateKeyWIF === w2.privateKeyWIF,
      );

      const wLeg = await generateWalletFromMnemonic(mnemonic, "", "LEGACY");
      const wSeg = await generateWalletFromMnemonic(mnemonic, "", "SEGWIT");
      assertBool(
        "legacy round-trip valid",
        (await validateRoundTrip(wLeg)).valid,
      );
      assertBool(
        "segwit round-trip valid",
        (await validateRoundTrip(wSeg)).valid,
      );
      assertBool("legacy address starts with 1", wLeg.address.startsWith("1"));
      assertBool("segwit address starts with 3", wSeg.address.startsWith("3"));
    }

    {
      const dice99 = Array(99).fill("1").join(" ");
      const dice150 = Array(150).fill("3").join(" ");

      const d1a = await generateMnemonicWithDice(dice99, 12, 0, true);
      const d1b = await generateMnemonicWithDice(dice99, 12, 0, true);
      assertBool("deterministic: same dice -> same mnemonic", d1a === d1b);
      assertBool(
        "deterministic: BIP39 checksum valid",
        await validateMnemonic(d1a),
      );
      assert("deterministic: 12-word count", d1a.split(" ").length, 12);

      const d2a = await generateMnemonicWithDice(dice99, 24, 0, true);
      const d2b = await generateMnemonicWithDice(dice99, 24, 0, true);
      assertBool("deterministic 24-word: same dice -> same", d2a === d2b);
      assertBool(
        "deterministic 24-word: BIP39 valid",
        await validateMnemonic(d2a),
      );
      assert("deterministic: 24-word count", d2a.split(" ").length, 24);

      const d3 = await generateMnemonicWithDice(dice150, 12, 0, true);
      assertBool(
        "deterministic: different dice -> different mnemonic",
        d1a !== d3,
      );

      const dIdx0 = await generateMnemonicWithDice(dice99, 12, 0, true);
      const dIdx5 = await generateMnemonicWithDice(dice99, 12, 5, true);
      assertBool(
        "deterministic: walletIndex produces unique wallets in batch",
        dIdx0 !== dIdx5,
      );
    }

    {
      const dice99 = Array(99).fill("2").join(" ");

      const m0 = await generateMnemonicWithDice(dice99, 12, 0, false);
      const m1 = await generateMnemonicWithDice(dice99, 12, 1, false);
      const m2 = await generateMnemonicWithDice(dice99, 12, 2, false);
      assertBool("mixed: index 0 ≠ index 1", m0 !== m1);
      assertBool("mixed: index 1 ≠ index 2", m1 !== m2);

      const mA = await generateMnemonicWithDice(dice99, 12, 0, false);
      const mB = await generateMnemonicWithDice(dice99, 12, 1, false);
      assertBool(
        "mixed: same dice+index -> different mnemonic each run (CSPRNG)",
        mA !== mB,
      );

      assertBool("mixed 0 BIP39 valid", await validateMnemonic(m0));
      assertBool("mixed 1 BIP39 valid", await validateMnemonic(m1));
    }

    {
      const dice = Array(99).fill("4").join(" ");
      const mnemonic = await generateMnemonicWithDice(dice, 12, 0, true);
      const w = await generateWalletFromMnemonic(mnemonic, "", "NATIVE_SEGWIT");
      const vr = await validateRoundTrip(w);

      assertBool("deterministic dice -> wallet round-trip valid", vr.valid);

      const mnemonic2 = await generateMnemonicWithDice(dice, 12, 0, true);
      const w2 = await generateWalletFromMnemonic(
        mnemonic2,
        "",
        "NATIVE_SEGWIT",
      );
      assertBool(
        "deterministic dice -> same address on repeat",
        w.address === w2.address,
      );
    }

    {
      const fakeWallet = {
        mnemonic:
          "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        privateKeyWIF: "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
        address: "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
        walletType: "LEGACY",
        path: "m/44'/0'/0'/0/0",
        passphrase: "",
      };
      const arr = [fakeWallet];
      secureWipeAll(arr);
      assertBool("wallet array emptied after secureWipeAll", arr.length === 0);
      assertBool(
        "wallet object nulled after wipe",
        fakeWallet.mnemonic === null,
      );
    }

    {
      assertBool(
        "string dispatch v1 -> independent SHA-256 reference vector",
        (await deriveStringMnemonic("v1", "abc", 0, 12)) ===
          "soda merit pave bundle fault combine warfare click ghost shield cactus unhappy",
      );
      assertBool(
        "string dispatch v2 -> independent PBKDF2 reference vector",
        (await deriveStringMnemonic(
          "v2",
          "Caf\u00e9 correct horse battery staple",
          0,
          12,
          2000,
        )) ===
          "hungry diamond leader blanket mention loan refuse sting budget lift exotic address",
      );
      let badVer = false;
      try {
        await deriveStringMnemonic("v3", "x", 0, 12);
      } catch (_) {
        badVer = true;
      }
      assertBool("string dispatch rejects unknown version", badVer);
    }

    {
      const sA = "Caf\u00e9 correct horse battery staple",
        sB = "Cafe\u0301 correct horse battery staple";
      const a12 = await generateMnemonicFromStringV2(sA, 12, 0, 2000);
      const a24 = await generateMnemonicFromStringV2(sA, 24, 0, 2000);
      assertBool(
        "string v2 12-word vector (independent PBKDF2-SHA512 reference)",
        a12 ===
          "hungry diamond leader blanket mention loan refuse sting budget lift exotic address",
      );
      assertBool(
        "string v2 24-word vector (independent PBKDF2-SHA512 reference)",
        a24 ===
          "hungry diamond leader blanket mention loan refuse sting budget lift exotic adult panel vendor buddy group exile donkey scare ocean element liquid mention inmate",
      );
      assertBool(
        "string v2 NFKD: composed == decomposed",
        a12 === (await generateMnemonicFromStringV2(sB, 12, 0, 2000)),
      );
      assertBool(
        "string v2 index separates wallets",
        a12 !== (await generateMnemonicFromStringV2(sA, 12, 1, 2000)),
      );
      assertBool(
        "string v2 iteration constant is 10^6",
        STRING_V2_ITERS === 1000000,
      );
      assertBool(
        "string v1 input layout, quantity 1: str||00 00 00 00 00",
        stringModeInputV1("abc", 0) === "abc\x00\x00\x00\x00\x00",
      );
      assertBool(
        "string v1 input layout, index 1",
        stringModeInputV1("abc", 1) === "abc\x00\x00\x00\x00\x01",
      );
    }

    {
      const S1 = "rel1 known string for kat!";
      assertBool(
        "rel1 derivation pinned (stringModeInputV1 + SHA-256) -> independent vector",
        (await generateMnemonicFromString(stringModeInputV1(S1, 0), 12)) ===
          "wonder term year already theme require fury hazard rigid alley there merge",
      );
      const d102 = "123456".repeat(17).split("").join(" ");
      const d102alt = d102.slice(0, -1) + "5";
      const dv2 = await generateMnemonicWithDice(d102, 12, 0, true, "v2");
      assertBool(
        "dice v2 deterministic -> independent vector",
        dv2 ===
          "flame sock until rib quantum ramp test wonder blush aware conduct junk",
      );
      assertBool(
        "dice v2: the LAST roll changes the wallet",
        dv2 !== (await generateMnemonicWithDice(d102alt, 12, 0, true, "v2")),
      );
      assertBool(
        "dice v1 (legacy) -> independent vector",
        (await generateMnemonicWithDice(d102, 12, 0, true, "v1")) ===
          "oven pony episode tool analyst together husband oil biology noble gesture head",
      );
      assertBool(
        "dice v1 (legacy) ignores the last roll (documented flaw)",
        (await generateMnemonicWithDice(d102alt, 12, 0, true, "v1")) ===
          (await generateMnemonicWithDice(d102, 12, 0, true, "v1")),
      );
      let thr = false;
      try {
        hexToBytes("abc");
      } catch (_) {
        thr = true;
      }
      assertBool("hexToBytes rejects odd length", thr);
      thr = false;
      try {
        hexToBytes("zz");
      } catch (_) {
        thr = true;
      }
      assertBool("hexToBytes rejects non-hex", thr);
      thr = false;
      try {
        bigIntToBytes32(-1n);
      } catch (_) {
        thr = true;
      }
      assertBool("bigIntToBytes32 rejects negative", thr);
      assertBool(
        "base58Decode('111') is exactly 3 zero bytes",
        base58Decode("111").length === 3,
      );
    }

    {
      const prevMode = entropyMode,
        prevKat = katPassed;
      const setV = (id, v) => {
        document.getElementById(id).value = v;
      };
      const runGen = async (ver, str) => {
        setEntropyMode("string");
        setV("string-input", str);
        setV("string-kdf-version", ver);
        setV("wallet-type", "NATIVE_SEGWIT");
        setV("word-count", "12");
        setV("quantity", "1");
        setV("passphrase", "");
        setV("passphrase-confirm", "");
        katPassed = true;
        ITER_OVERRIDE = 2000;
        window.__katQuiet = true;
        try {
          await generate();
        } finally {
          katPassed = prevKat;
          ITER_OVERRIDE = null;
          window.__katQuiet = false;
        }
        const w0 = generatedWallets[0];
        const out = w0
          ? {
              m: w0.mnemonic,
              a: w0.address,
              r: w0.recipe && w0.recipe.lines.join("|"),
            }
          : null;
        secureWipeAll(generatedWallets);
        return out;
      };
      const e2 = await runGen("v2", "Caf\u00e9 correct horse battery staple");
      assertBool(
        "generate() end-to-end v2 -> independent mnemonic",
        !!e2 &&
          e2.m ===
            "hungry diamond leader blanket mention loan refuse sting budget lift exotic address",
      );
      assertBool(
        "generate() end-to-end v2 -> independent address",
        !!e2 && e2.a === "bc1qrafqmy3lm4pfsjf2s83ky8m0zyhpwy5f6yhhj8",
      );
      assertBool(
        "generate() records a v2 recipe",
        !!e2 && /Version: v2/.test(e2.r) && /Iterations: 2000/.test(e2.r),
      );
      const e1 = await runGen("v1", "rel1 known string for kat!");
      assertBool(
        "generate() end-to-end v1 (rel1) -> independent mnemonic",
        !!e1 &&
          e1.m ===
            "wonder term year already theme require fury hazard rigid alley there merge",
      );
      assertBool(
        "generate() end-to-end v1 (rel1) -> independent address",
        !!e1 && e1.a === "bc1q3mzp54df6ttccyjy54wgh2lkkftg8tzq8pk5yw",
      );
      setV("string-kdf-version", "v2");
      setV("string-input", "");
      document.getElementById("results-area").innerHTML = "";
      document.getElementById("print-area").innerHTML = "";
      document.getElementById("wipe-btn").classList.add("hidden");
      document.getElementById("action-row").classList.add("hidden");
      setEntropyMode(prevMode);
    }

    {
      const knownHash =
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
      const entropy16 = hexToBytes(knownHash.slice(0, 32));
      const expectedMnemonic =
        "coconut mystery hub satoshi any mandate option alter client column judge diamond";
      void entropy16;
      const actualMnemonic = await generateMnemonicFromString("hello", 12);
      assertBool(
        "SHA256('hello') -> known 12-word mnemonic matches",
        expectedMnemonic === actualMnemonic,
      );

      const entropy32 = hexToBytes(knownHash);
      const expected24 =
        "coconut mystery hub satoshi any mandate option alter client column judge destroy ramp august idea visual drastic vicious scissors grocery circle shift gauge naive";
      void entropy32;
      const actual24 = await generateMnemonicFromString("hello", 24);
      assertBool(
        "SHA256('hello') -> known 24-word mnemonic matches",
        expected24 === actual24,
      );

      assertBool(
        "'hello' 12-word BIP39 valid",
        await validateMnemonic(actualMnemonic),
      );
      assertBool(
        "'hello' 24-word BIP39 valid",
        await validateMnemonic(actual24),
      );
    }

    {
      const diceString = Array(99).fill("1").join(" ");
      const fromDice = await generateMnemonicWithDice(diceString, 12, 0, true);
      const fromString = await generateMnemonicFromString(diceString, 12);
      assertBool(
        "dice mode ≠ string mode for same input characters",
        fromDice !== fromString,
      );
    }

    {
      const k1pub = privateKeyToPublicKey(1n, true);
      const k1addr = await pubKeyToLegacy(k1pub);
      assertBool(
        "k=1 legacy address unchanged",
        k1addr === "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
      );

      const k1nsw = await pubKeyToNativeSegwit(k1pub);
      assertBool(
        "k=1 native segwit address unchanged",
        k1nsw === "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
      );

      const seed = await mnemonicToSeed(stdMnemonic, "");
      assertBool("BIP39 seed vector first byte", seed[0] === 0x5e);
      assertBool("BIP39 seed vector length", seed.length === 64);
    }

    {
      const w = await generateWalletFromMnemonic(
        stdMnemonic,
        "",
        "TAPROOT",
        0,
        0,
      );
      assertBool(
        "Taproot address starts with bc1p",
        w.address.startsWith("bc1p"),
      );
      assertBool("Taproot address length is 62 chars", w.address.length === 62);
      assertBool(
        "Taproot address contains only valid bech32m charset",
        /^bc1p[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}$/.test(w.address),
      );
      assertBool(
        "Taproot derivation path is m/86'",
        w.path.startsWith("m/86'"),
      );
      assertBool("Taproot typeName correct", w.typeName === "Taproot (P2TR)");
      assertBool("Taproot walletType field", w.walletType === "TAPROOT");
    }

    {
      const knownAddress =
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
      const w = await generateWalletFromMnemonic(
        stdMnemonic,
        "",
        "TAPROOT",
        0,
        0,
      );
      assert("BIP86 vector 0/0 address matches spec", w.address, knownAddress);

      const knownAddress1 =
        "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh";
      const w1 = await generateWalletFromMnemonic(
        stdMnemonic,
        "",
        "TAPROOT",
        0,
        1,
      );
      assert(
        "BIP86 vector 0/1 address matches spec",
        w1.address,
        knownAddress1,
      );
    }

    {
      const mnemonic = await generateMnemonicFromString(
        "taproot-test-string-for-round-trip-validation-over-50-chars!!",
        12,
      );
      const w = await generateWalletFromMnemonic(mnemonic, "", "TAPROOT");
      const vr = await validateRoundTrip(w);
      assertBool("Taproot round-trip valid", vr.valid);
      assertBool("Taproot round-trip zero errors", vr.errors.length === 0);
      assertBool(
        "Taproot address starts bc1p after round-trip",
        w.address.startsWith("bc1p"),
      );

      const wp = await generateWalletFromMnemonic(
        mnemonic,
        "hunter2",
        "TAPROOT",
      );
      const vrp = await validateRoundTrip(wp);
      assertBool("Taproot+passphrase round-trip valid", vrp.valid);
      assertBool(
        "Taproot address ≠ Taproot+passphrase address",
        w.address !== wp.address,
      );
    }

    {
      const w1 = await generateWalletFromMnemonic(
        stdMnemonic,
        "",
        "TAPROOT",
        0,
        0,
      );
      const w2 = await generateWalletFromMnemonic(
        stdMnemonic,
        "",
        "TAPROOT",
        0,
        0,
      );
      assertBool(
        "Taproot: same seed -> same address",
        w1.address === w2.address,
      );
      assertBool(
        "Taproot: same seed -> same WIF",
        w1.privateKeyWIF === w2.privateKeyWIF,
      );

      const w3 = await generateWalletFromMnemonic(
        stdMnemonic,
        "",
        "TAPROOT",
        0,
        1,
      );
      assertBool("Taproot: index 0 ≠ index 1", w1.address !== w3.address);

      const w4 = await generateWalletFromMnemonic(
        stdMnemonic,
        "",
        "TAPROOT",
        1,
        0,
      );
      assertBool("Taproot: account 0 ≠ account 1", w1.address !== w4.address);
    }

    {
      const wTap = await generateWalletFromMnemonic(stdMnemonic, "", "TAPROOT");
      const wNsw = await generateWalletFromMnemonic(
        stdMnemonic,
        "",
        "NATIVE_SEGWIT",
      );
      const wSeg = await generateWalletFromMnemonic(stdMnemonic, "", "SEGWIT");
      const wLeg = await generateWalletFromMnemonic(stdMnemonic, "", "LEGACY");

      assertBool(
        "Taproot address ≠ Native SegWit address",
        wTap.address !== wNsw.address,
      );
      assertBool(
        "Taproot address ≠ SegWit address",
        wTap.address !== wSeg.address,
      );
      assertBool(
        "Taproot address ≠ Legacy address",
        wTap.address !== wLeg.address,
      );
      assertBool("Taproot prefix bc1p", wTap.address.startsWith("bc1p"));
      assertBool("Native SegWit prefix bc1q", wNsw.address.startsWith("bc1q"));
      assertBool("SegWit prefix 3", wSeg.address.startsWith("3"));
      assertBool("Legacy prefix 1", wLeg.address.startsWith("1"));
      assertBool(
        "Taproot WIF ≠ Legacy WIF (different path)",
        wTap.privateKeyWIF !== wLeg.privateKeyWIF,
      );
    }

    {
      const pubKey1 = privateKeyToPublicKey(1n, true);
      const taprootAddr1 = await pubKeyToTaproot(pubKey1);
      assertBool(
        "k=1 taproot address starts bc1p",
        taprootAddr1.startsWith("bc1p"),
      );
      assertBool("k=1 taproot address length 62", taprootAddr1.length === 62);

      const pubKey2 = privateKeyToPublicKey(2n, true);
      const taprootAddr2 = await pubKeyToTaproot(pubKey2);
      assertBool("k=1 taproot ≠ k=2 taproot", taprootAddr1 !== taprootAddr2);

      const taprootAddr1b = await pubKeyToTaproot(pubKey1);
      assertBool(
        "pubKeyToTaproot deterministic",
        taprootAddr1 === taprootAddr1b,
      );

      const nswAddr1 = await pubKeyToNativeSegwit(pubKey1);
      assertBool(
        "taproot ≠ native segwit from same pubkey",
        taprootAddr1 !== nswAddr1,
      );
    }

    {
      const pubKey = privateKeyToPublicKey(42n, true);
      const taprootAddr = await pubKeyToTaproot(pubKey);
      const nswAddr = await pubKeyToNativeSegwit(pubKey);

      assertBool(
        "bc1p address does not match bc1q pattern",
        !/^bc1q/.test(taprootAddr),
      );
      assertBool(
        "bc1q address does not match bc1p pattern",
        !/^bc1p/.test(nswAddr),
      );
      assertBool("taproot address exactly 62 chars", taprootAddr.length === 62);
      assertBool(
        "native segwit address exactly 42 chars",
        nswAddr.length === 42,
      );
    }

    {
      const addresses = await deriveMultipleAddresses(
        stdMnemonic,
        "",
        "TAPROOT",
        5,
        0,
        0,
        null,
        0,
      );
      assertBool(
        "deriveMultipleAddresses returns 5 taproot",
        addresses.length === 5,
      );
      assertBool(
        "index 0 starts bc1p",
        addresses[0].address.startsWith("bc1p"),
      );
      assertBool(
        "index 4 starts bc1p",
        addresses[4].address.startsWith("bc1p"),
      );
      assertBool(
        "all addresses unique",
        new Set(addresses.map((a) => a.address)).size === 5,
      );
      assertBool("path uses 86'", addresses[0].path.startsWith("m/86'"));
      assertBool(
        "index field matches",
        addresses[0].index === 0 && addresses[4].index === 4,
      );

      assert(
        "deriveMultipleAddresses[0] matches BIP86 vector",
        addresses[0].address,
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
      );

      const addressesFrom3 = await deriveMultipleAddresses(
        stdMnemonic,
        "",
        "TAPROOT",
        3,
        0,
        0,
        null,
        3,
      );
      assertBool(
        "startIndex=3: first index is 3",
        addressesFrom3[0].index === 3,
      );
      assertBool(
        "startIndex=3: path ends in /3",
        addressesFrom3[0].path.endsWith("/3"),
      );
      assertBool(
        "startIndex=3: address[0] matches addresses[3] from full range",
        addressesFrom3[0].address === addresses[3].address,
      );
    }

    {
      const w = await generateWalletFromMnemonic(stdMnemonic, "", "TAPROOT");
      assertBool(
        "Taproot WIF length in valid range (51-52)",
        w.privateKeyWIF.length >= 51 && w.privateKeyWIF.length <= 52,
      );
      assertBool(
        "Taproot WIF starts with K or L (compressed mainnet)",
        w.privateKeyWIF.startsWith("K") || w.privateKeyWIF.startsWith("L"),
      );
    }

    {
      const pubKey6 = privateKeyToPublicKey(6n, true);
      assertBool("k=6 has odd y (0x03 prefix)", pubKey6[0] === 0x03);

      const taprootAddr6 = await pubKeyToTaproot(pubKey6);
      assertBool(
        "odd-parity key: address starts bc1p",
        taprootAddr6.startsWith("bc1p"),
      );
      assertBool(
        "odd-parity key: address length 62",
        taprootAddr6.length === 62,
      );

      const taprootAddr6b = await pubKeyToTaproot(pubKey6);
      assertBool(
        "odd-parity key: deterministic",
        taprootAddr6 === taprootAddr6b,
      );

      const pubKey1 = privateKeyToPublicKey(1n, true);
      assertBool("k=1 has even y (0x02 prefix)", pubKey1[0] === 0x02);
      const taprootAddr1 = await pubKeyToTaproot(pubKey1);
      assertBool(
        "even-parity ≠ odd-parity taproot address",
        taprootAddr1 !== taprootAddr6,
      );

      let foundOdd = null;
      for (let i = 0; i < 20; i++) {
        const w = await generateWalletFromMnemonic(
          stdMnemonic,
          "",
          "TAPROOT",
          0,
          i,
        );
        const pub = privateKeyToPublicKey(
          bytesToBigInt(hexToBytes(w.privateKeyHex)),
          true,
        );
        if (pub[0] === 0x03) {
          foundOdd = w;
          break;
        }
      }

      if (foundOdd) {
        const vr = await validateRoundTrip(foundOdd);
        assertBool("odd-parity full wallet round-trip valid", vr.valid);
        assertBool(
          "odd-parity full wallet address starts bc1p",
          foundOdd.address.startsWith("bc1p"),
        );
      } else {
        assertBool("found an odd-parity key in first 20 indices", false);
      }
    }

    const allPass = results.every((r) => r.pass);
    katBanner.textContent = allPass
      ? `ALL ${results.length} KNOWN-ANSWER TESTS PASSED`
      : `KAT FAILED, DO NOT USE`;
    katBanner.style.background = allPass
      ? "rgba(0,255,65,0.12)"
      : "rgba(255,0,0,0.15)";
    katBanner.style.border = allPass
      ? "1px solid var(--green)"
      : "1px solid var(--red)";
    katBanner.style.color = allPass ? "var(--green)" : "var(--red)";

    if (!allPass) {
      const details = results
        .filter((r) => !r.pass)
        .map((r) => `${r.name}: ${r.msg}`)
        .join("; ");
      katBanner.textContent += ` – ${details}`;
    }
    return allPass;
  }

  const APP_VERSION = "2.1";
  let ITER_OVERRIDE = null;
  let BUILD_FP = "",
    WL_HASH = "";

  async function sha256Hex(str) {
    const d = new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str)),
    );
    return bytesToHex(d);
  }
  function readDiceVer() {
    const el = document.getElementById("dice-ver");
    return el ? el.value : "v2";
  }
  function bip85PathFor(app, index, wordCount, bytes) {
    if (app === "mnemonic") return `m/83696968'/39'/0'/${wordCount}'/${index}'`;
    if (app === "xprv") return `m/83696968'/32'/${index}'`;
    return `m/83696968'/128169'/${bytes}'/${index}'`;
  }
  function buildRecipe(i, words, walletType, passUsed) {
    const L = [];
    const n = words === 24 ? 32 : 16;
    if (entropyMode === "string") {
      const ver = document.getElementById("string-kdf-version").value;
      L.push(
        "STRING-MODE RECIPE (the string itself is NOT stored - you must remember it exactly)",
      );
      L.push(
        "Version: " + ver,
        "Wallet index: " + i,
        "Words: " + words,
        "Wallet type: " + walletType,
      );
      if (ver === "v2") {
        L.push("Iterations: " + (ITER_OVERRIDE || STRING_V2_ITERS));
        L.push("Step 1: s = NFKD(string), encoded as UTF-8");
        L.push(
          'Step 2: raw = PBKDF2-HMAC-SHA512(password=s, salt="airgap-predator/string-v2/' +
            i +
            '", iterations as above, 32 bytes)',
        );
        L.push(
          "Step 3: entropy = first " +
            n +
            " bytes of raw -> BIP39 English mnemonic",
        );
      } else {
        L.push(
          "Step 1: input = UTF-8(string) || 0x00 || uint32-big-endian(index)  (no normalization)",
        );
        L.push(
          "Step 2: entropy = first " +
            n +
            " bytes of SHA-256(input) -> BIP39 English mnemonic",
        );
      }
      L.push(
        "Seed: BIP39 PBKDF2 (2048 rounds), passphrase " +
          (passUsed ? "USED - keep it separately" : "empty") +
          "; address path as printed above",
      );
    } else if (entropyMode === "dice" && diceDeterministic) {
      L.push(
        "RECIPE: dice (deterministic), derivation " +
          readDiceVer() +
          ", wallet index " +
          i +
          ", words " +
          words,
      );
      L.push(
        readDiceVer() === "v2"
          ? "entropy = first " +
              n +
              " bytes of SHA-256( SHA-256(roll digits concatenated)[0:" +
              n +
              "] || 0x00 || uint32-BE(index) ); keep the exact rolls"
          : "legacy derivation (base-6 big number of the rolls); keep the exact rolls",
      );
    } else {
      L.push(
        "RECIPE: random entropy - NOT reproducible. The seed phrase is the only backup.",
      );
    }
    return { mode: entropyMode, lines: L };
  }
  function recipeLines(w) {
    if (!w.recipe) return [];
    const L = ["", ...w.recipe.lines];
    if (w.recipe.mode === "string") L.push("Address: " + w.address);
    return L;
  }
  function verifyLines(w) {
    return [
      "Generated:   " + (w.generatedAt || "-"),
      "SHA-256(address): " + (w.addressSha256 || "-"),
      "Build fingerprint: " + (BUILD_FP || "-"),
      "Wordlist SHA-256:  " + (WL_HASH || "-"),
    ];
  }
  function linesHtml(lines) {
    return lines.map((l) => esc(l)).join("<br>");
  }
  function recipeHtml(w) {
    if (!w.recipe) return "";
    const L = recipeLines(w).filter((l) => l !== "");
    return (
      '<div class="print-label" style="margin-top:10px;font-size:10px;line-height:1.4;word-break:break-word;">' +
      linesHtml(L) +
      "</div>"
    );
  }
  function verifyHtml(w) {
    return (
      '<div class="print-label" style="margin-top:6px;font-size:9px;line-height:1.3;word-break:break-all;">' +
      linesHtml(verifyLines(w)) +
      "</div>"
    );
  }

  async function computeFingerprints() {
    const fpWordlist = document.getElementById("fp-wordlist");
    const fpBuild = document.getElementById("fp-build");
    if (!fpWordlist || !fpBuild) return;

    try {
      WL_HASH = await sha256Hex(WORDLIST.join("\n"));
      BUILD_FP = await sha256Hex(
        Array.from(document.scripts)
          .map((s) => s.textContent)
          .join("\n"),
      );
      fpWordlist.textContent = WL_HASH;
      fpBuild.textContent = BUILD_FP;
    } catch (e) {
      console.error(e);
    }
  }

  document.addEventListener("DOMContentLoaded", computeFingerprints);
  document
    .getElementById("fp-wordlist-copy")
    ?.addEventListener("click", (e) => copyText(WL_HASH, e.target));
  document
    .getElementById("fp-build-copy")
    ?.addEventListener("click", (e) => copyText(BUILD_FP, e.target));

  document.querySelectorAll(".path-pick").forEach((el) =>
    el.addEventListener("click", () => {
      document.getElementById("hd-custom-path").value = el.dataset.path;
      updatePathPreview();
    }),
  );

  function syncStringUi() {
    const v = document.getElementById("string-kdf-version").value;
    document
      .getElementById("string-kdf-warn")
      .classList.toggle("hidden", v !== "v1");
  }
  function forceV2() {
    const s = document.getElementById("string-kdf-version");
    if (!s) return;
    s.value = "v2";
    s.dispatchEvent(new window.Event("change"));
    syncStringUi();
    const d = document.getElementById("dice-ver");
    if (d) d.value = "v2";
  }
  document
    .getElementById("string-kdf-version")
    .addEventListener("change", syncStringUi);
  window.addEventListener("DOMContentLoaded", forceV2);
  window.addEventListener("pageshow", forceV2);
  forceV2();
  try {
    if (
      !(
        window.CSS &&
        CSS.supports &&
        CSS.supports("-webkit-text-security", "disc")
      )
    )
      document.getElementById("string-mask-note").classList.remove("hidden");
  } catch (_) {}

  document.getElementById("recipe-run").addEventListener("click", async () => {
    const out = document.getElementById("recipe-out"),
      btn = document.getElementById("recipe-run");
    btn.disabled = true;
    try {
      const txt = document.getElementById("recipe-in").value;
      const get = (k) => {
        const m = txt.match(
          new RegExp("^\\s*" + k + "\\s*:\\s*(\\S+)\\s*$", "im"),
        );
        return m ? m[1] : null;
      };
      if (!txt.trim()) throw new Error("Paste a recipe first.");
      const ver = (get("Version") || "").toLowerCase(),
        idx = parseInt(get("Wallet index"), 10),
        words = parseInt(get("Words"), 10);
      const wt = (get("Wallet type") || "")
          .toUpperCase()
          .replace(/[\s-]+/g, "_"),
        addr = get("Address"),
        iters = parseInt(get("Iterations") || "0", 10);
      const str = document.getElementById("recipe-string").value,
        pass = document.getElementById("recipe-pass").value;
      if (ver !== "v1" && ver !== "v2")
        throw new Error("recipe needs 'Version: v1' or 'Version: v2'");
      if (!Number.isInteger(idx) || idx < 0)
        throw new Error("recipe needs 'Wallet index: N'");
      if (words !== 12 && words !== 24)
        throw new Error("recipe needs 'Words: 12' or 'Words: 24'");
      if (!["LEGACY", "SEGWIT", "NATIVE_SEGWIT", "TAPROOT"].includes(wt))
        throw new Error("recipe needs a valid 'Wallet type:'");
      if (!str) throw new Error("enter the exact string");
      if (ver === "v2" && iters && iters < 1000)
        throw new Error("implausible iteration count");
      out.innerHTML = '<div class="text-dim small">computing...</div>';
      const m = await deriveStringMnemonic(
        ver,
        str,
        idx,
        words,
        iters || STRING_V2_ITERS,
      );
      const w = await generateWalletFromMnemonic(m, pass, wt);
      const ok = addr
        ? /^bc1/i.test(addr)
          ? w.address === addr.toLowerCase()
          : w.address === addr
        : null;
      out.innerHTML =
        '<div class="alert ' +
        (ok === false ? "danger" : "info") +
        '"><div class="alert-text"><strong>' +
        (ok === true
          ? "MATCH - recipe reproduces the printed address"
          : ok === false
            ? "MISMATCH - wrong string, passphrase, or recipe"
            : "Computed (no Address line in recipe to compare)") +
        "</strong><br>Address: " +
        esc(w.address) +
        "<br>Seed phrase: " +
        esc(m) +
        "</div></div>";
      secureWipe(w);
    } catch (e) {
      out.innerHTML =
        '<div class="alert danger"><div class="alert-text">' +
        esc(e.message) +
        "</div></div>";
    }
    btn.disabled = false;
  });

  document.getElementById("vp-run").addEventListener("click", async () => {
    const out = document.getElementById("vp-out"),
      typed = document.getElementById("vp-in").value.trim();
    if (!typed) {
      out.textContent = "type or scan the address first";
      return;
    }
    const v = await validateBitcoinAddress(typed);
    const idx = generatedWallets.findIndex((w) => w.address === typed);
    const L = [
      v.valid ? "checksum OK (" + v.type + ")" : "INVALID: " + v.reason,
      idx >= 0
        ? "MATCHES wallet #" + (idx + 1) + " generated in this session"
        : generatedWallets.length
          ? "does NOT match any wallet generated in this session"
          : "no wallets in this session to compare (use Recipe Recovery for older wallets)",
      "SHA-256(address): " + (await sha256Hex(typed)),
    ];
    out.innerHTML = linesHtml(L);
  });

  (function () {
    const LIMIT = 5 * 60 * 1000;
    let t = null,
      locked = false;
    const results = document.getElementById("results-area");
    const bar = document.createElement("button");
    bar.className = "btn btn-secondary hidden";
    bar.id = "unlock-btn";
    bar.textContent = "🔒 Locked after 5 minutes idle - click to reveal";
    results.parentNode.insertBefore(bar, results);
    function lock() {
      if (locked || !generatedWallets.length) return;
      locked = true;
      results.style.visibility = "hidden";
      document.querySelectorAll(".qr-popover-open").forEach((n) => n.remove());
      bar.classList.remove("hidden");
    }
    function unlock() {
      locked = false;
      results.style.visibility = "";
      bar.classList.add("hidden");
      reset();
    }
    function reset() {
      if (locked) return;
      clearTimeout(t);
      t = setTimeout(lock, LIMIT);
    }
    ["mousemove", "keydown", "click", "touchstart", "scroll"].forEach((ev) =>
      document.addEventListener(ev, reset, { passive: true }),
    );
    bar.addEventListener("click", unlock);
    window.__unlockResults = unlock;
    window.__lockResults = lock;
    reset();
  })();

  let katPassed = false;
  window.addEventListener("DOMContentLoaded", async () => {
    try {
      katPassed = await runKAT();
    } catch (e) {
      katPassed = false;
      console.error("KAT crashed:", e);
      katBanner.textContent = "KAT CRASHED: " + e.message + " - DO NOT USE";
      katBanner.style.background = "rgba(255,0,0,0.15)";
      katBanner.style.border = "1px solid var(--red)";
      katBanner.style.color = "var(--red)";
    }
  });
}
export {
  generateMnemonicFromString,
  generateMnemonicWithDice,
  generateWalletFromMnemonic,
  deriveMultipleAddresses,
  validateMnemonic,
  validateRoundTrip,
  entropyToMnemonic,
  mnemonicToSeed,
  privateKeyToPublicKey,
  privateKeyToWIF,
  pubKeyToLegacy,
  pubKeyToNativeSegwit,
  pubKeyToTaproot,
  hexToBytes,
  bytesToHex,
  bytesToBigInt,
  secureWipe,
  secureWipeAll,
};
