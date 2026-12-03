// Post-quantum envelope "clpq1" (server side: counterlure/src/pq-envelope.js).
//
// The OpenPGP layer in proto.js uses X25519. A future quantum computer could break that, so traffic
// recorded today could be read later. This layer wraps the OpenPGP message in ML-KEM-768 (FIPS 203)
// + AES-256-GCM, so a recording stays secret unless BOTH X25519 and ML-KEM-768 are broken.
//
// Wire: "CLPQ1." b64url(ML-KEM ciphertext) "." b64url(iv) "." b64url(AES-GCM ciphertext||tag)
// key  = HKDF-SHA256(ikm = ML-KEM shared secret, salt = ML-KEM ciphertext, info = "counterlure-cli/pq1 <dir>")
// aad  = "CLPQ1.<dir>", dir = "request" | "reply".
//
// ML-KEM is Node's own (OpenSSL 3.5, FIPS 203), the same code the server uses, so this needs Node 24
// or later. @noble/post-quantum stays as a test-only cross-check that the two implementations agree.
import crypto from 'node:crypto';

if (typeof crypto.encapsulate !== 'function') {
  throw new Error(`counterlure-cli needs Node.js 24 or later for post-quantum encryption (this is ${process.version}).`);
}

export const PQ_CONTENT_TYPE = 'application/x-counterlure-pq1';
export const PQ_PUBLIC_BYTES = 1184;
const KEM = 'ml-kem-768';
const PREFIX = 'CLPQ1.';
const CT_BYTES = 1088;

const aeadKey = (ss, ct, dir) => Buffer.from(crypto.hkdfSync('sha256', ss, ct, `counterlure-cli/pq1 ${dir}`, 32));

const toPublicKey = (k) => (k instanceof crypto.KeyObject ? k
  : crypto.createPublicKey({ key: Buffer.from(k), format: 'raw-public', asymmetricKeyType: KEM }));

// A one-time key pair: publicKey is the raw 1184-byte encoding (what goes on the wire), secretKey a KeyObject.
export function keygen() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync(KEM);
  return { publicKey: new Uint8Array(publicKey.export({ format: 'raw-public' })), secretKey: privateKey };
}

export function seal(publicKey, bytes, dir) {
  const { sharedKey, ciphertext } = crypto.encapsulate(toPublicKey(publicKey));
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', aeadKey(sharedKey, ciphertext, dir), iv);
  c.setAAD(Buffer.from(PREFIX + dir));
  const body = Buffer.concat([c.update(bytes), c.final(), c.getAuthTag()]);
  return `${PREFIX}${Buffer.from(ciphertext).toString('base64url')}.${iv.toString('base64url')}.${body.toString('base64url')}`;
}

export function open(secretKey, wire, dir) {
  if (typeof wire !== 'string' || !wire.startsWith(PREFIX)) throw new Error('not a clpq1 envelope');
  const parts = wire.slice(PREFIX.length).trim().split('.');
  if (parts.length !== 3) throw new Error('not a clpq1 envelope');
  const [ct, iv, body] = parts.map((x) => Buffer.from(x, 'base64url'));
  if (ct.length !== CT_BYTES || iv.length !== 12 || body.length < 16) throw new Error('not a clpq1 envelope');
  const ss = crypto.decapsulate(secretKey, ct);
  const d = crypto.createDecipheriv('aes-256-gcm', aeadKey(ss, ct, dir), iv);
  d.setAAD(Buffer.from(PREFIX + dir));
  d.setAuthTag(body.subarray(body.length - 16));
  return Buffer.concat([d.update(body.subarray(0, body.length - 16)), d.final()]);
}
