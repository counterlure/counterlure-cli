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
// ML-KEM here is @noble/post-quantum (pure JS, pinned to an exact version): Node 22 has no native
// ML-KEM. The server uses OpenSSL's; the server's tests check the two agree.
import crypto from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

export const PQ_CONTENT_TYPE = 'application/x-counterlure-pq1';
export const PQ_PUBLIC_BYTES = 1184;
const PREFIX = 'CLPQ1.';
const CT_BYTES = 1088;

const aeadKey = (ss, ct, dir) => Buffer.from(crypto.hkdfSync('sha256', ss, ct, `counterlure-cli/pq1 ${dir}`, 32));

export const keygen = () => ml_kem768.keygen();

export function seal(publicKey, bytes, dir) {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', aeadKey(sharedSecret, cipherText, dir), iv);
  c.setAAD(Buffer.from(PREFIX + dir));
  const body = Buffer.concat([c.update(bytes), c.final(), c.getAuthTag()]);
  return `${PREFIX}${Buffer.from(cipherText).toString('base64url')}.${iv.toString('base64url')}.${body.toString('base64url')}`;
}

export function open(secretKey, wire, dir) {
  if (typeof wire !== 'string' || !wire.startsWith(PREFIX)) throw new Error('not a clpq1 envelope');
  const parts = wire.slice(PREFIX.length).trim().split('.');
  if (parts.length !== 3) throw new Error('not a clpq1 envelope');
  const [ct, iv, body] = parts.map((x) => Buffer.from(x, 'base64url'));
  if (ct.length !== CT_BYTES || iv.length !== 12 || body.length < 16) throw new Error('not a clpq1 envelope');
  const ss = ml_kem768.decapsulate(new Uint8Array(ct), secretKey);
  const d = crypto.createDecipheriv('aes-256-gcm', aeadKey(ss, ct, dir), iv);
  d.setAAD(Buffer.from(PREFIX + dir));
  d.setAuthTag(body.subarray(body.length - 16));
  return Buffer.concat([d.update(body.subarray(0, body.length - 16)), d.final()]);
}
