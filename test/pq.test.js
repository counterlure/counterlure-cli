// The clpq1 post-quantum envelope (lib/pq.js) and the pinned server ML-KEM key.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { PQ_PUBLIC_BYTES, keygen, open, seal } from '../lib/pq.js';
import { SERVER_PQ_KEY, SERVER_PQ_SHA256 } from '../lib/server-key.js';

test('the pinned ML-KEM-768 server key has the right size and matches its pinned SHA-256', () => {
  const raw = Buffer.from(SERVER_PQ_KEY, 'base64');
  assert.equal(raw.length, PQ_PUBLIC_BYTES);
  assert.equal(crypto.createHash('sha256').update(raw).digest('hex'), SERVER_PQ_SHA256);
});

test('seal/open round trip; wrong key, wrong direction and any flipped byte are refused', () => {
  const a = keygen(), b = keygen();
  const msg = crypto.randomBytes(5000);
  const w = seal(a.publicKey, msg, 'request');
  assert.match(w, /^CLPQ1\.[\w-]+\.[\w-]+\.[\w-]+$/);
  assert.equal(open(a.secretKey, w, 'request').compare(msg), 0);
  assert.throws(() => open(b.secretKey, w, 'request'));
  assert.throws(() => open(a.secretKey, w, 'reply'));
  for (const at of [8, 1500, w.length - 3]) {
    const bad = w.slice(0, at) + (w[at] === 'A' ? 'B' : 'A') + w.slice(at + 1);
    assert.throws(() => open(a.secretKey, bad, 'request'));
  }
  assert.throws(() => open(a.secretKey, 'CLPQ1.x.y', 'request'));
  assert.throws(() => open(a.secretKey, '-----BEGIN PGP MESSAGE-----', 'request'));
});

test('every seal uses a fresh encapsulation and IV', () => {
  const { publicKey } = keygen();
  const m = Buffer.from('same message');
  assert.notEqual(seal(publicKey, m, 'request'), seal(publicKey, m, 'request'));
});

test('native ML-KEM agrees with an independent implementation (@noble/post-quantum, test-only)', async () => {
  const { ml_kem768 } = await import('@noble/post-quantum/ml-kem.js');
  // native key, noble encapsulates; native decapsulates
  const a = keygen();
  const n = ml_kem768.encapsulate(a.publicKey);
  assert.equal(Buffer.compare(crypto.decapsulate(a.secretKey, Buffer.from(n.cipherText)), Buffer.from(n.sharedSecret)), 0);
  // noble key, native seals; noble's shared secret opens the envelope
  const b = ml_kem768.keygen();
  const w = seal(b.publicKey, Buffer.from('interop'), 'reply');
  const [ct, iv, body] = w.slice(6).split('.').map((x) => Buffer.from(x, 'base64url'));
  const ss = ml_kem768.decapsulate(new Uint8Array(ct), b.secretKey);
  const key = crypto.hkdfSync('sha256', ss, ct, 'counterlure-cli/pq1 reply', 32);
  const d = crypto.createDecipheriv('aes-256-gcm', Buffer.from(key), iv);
  d.setAAD(Buffer.from('CLPQ1.reply')); d.setAuthTag(body.subarray(-16));
  assert.equal(Buffer.concat([d.update(body.subarray(0, -16)), d.final()]).toString(), 'interop');
});
