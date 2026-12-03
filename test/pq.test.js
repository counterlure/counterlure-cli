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
