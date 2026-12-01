const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');

const asym = require('../../src/crypto/asymmetric');

test('generateUserKeyPair menghasilkan pasangan RSA-2048 valid dan fingerprint SHA-256', async () => {
  const kp = await asym.generateUserKeyPair();
  assert.ok(kp.publicKey.includes('BEGIN PUBLIC KEY'));
  assert.ok(kp.privateKey.includes('BEGIN PRIVATE KEY'));
  assert.match(kp.fingerprint, /^[0-9a-f]{64}$/);
  assert.strictEqual(asym.fingerprintPublicKey(kp.publicKey), kp.fingerprint);
});

test('private key terenkripsi dengan password bisa dibuka kembali, gagal jika password/AAD salah', async () => {
  const { privateKey } = await asym.generateUserKeyPair();
  const { encryptedPrivateKey, salt } = await asym.encryptPrivateKey(privateKey, 'RahasiaKuat123', 'user:1:privkey');

  assert.ok(!encryptedPrivateKey.includes(Buffer.from('BEGIN PRIVATE KEY')));

  const opened = await asym.decryptPrivateKey(encryptedPrivateKey, 'RahasiaKuat123', salt, 'user:1:privkey');
  assert.strictEqual(opened, privateKey);

  await assert.rejects(asym.decryptPrivateKey(encryptedPrivateKey, 'PasswordSalah', salt, 'user:1:privkey'));
  await assert.rejects(asym.decryptPrivateKey(encryptedPrivateKey, 'RahasiaKuat123', salt, 'user:2:privkey'));
});

test('encryptShareKeyForTransfer / decryptShareKeyFromTransfer round-trip (termasuk spasi/newline copy-paste)', async () => {
  const recipient = await asym.generateUserKeyPair();
  const shareId = crypto.randomUUID();
  const shareKey = crypto.randomBytes(32);

  const pkg = asym.encryptShareKeyForTransfer(recipient.publicKey, { shareId, shareKey });
  assert.ok(pkg.startsWith(asym.PACKAGE_PREFIX));

  // Simulasikan teks terpecah baris baru saat dikirim lewat WhatsApp/Email
  const wrappedForChat = `  ${pkg.slice(0, 40)}\n${pkg.slice(40, 120)}  \r\n${pkg.slice(120)} `;
  const decoded = asym.decryptShareKeyFromTransfer(recipient.privateKey, wrappedForChat);

  assert.strictEqual(decoded.shareId, shareId);
  assert.deepStrictEqual(decoded.shareKey, shareKey);
});

test('RSA-OAEP bersifat probabilistik: enkripsi data sama menghasilkan paket berbeda', async () => {
  const recipient = await asym.generateUserKeyPair();
  const input = { shareId: 'share-1', shareKey: crypto.randomBytes(32) };

  const a = asym.encryptShareKeyForTransfer(recipient.publicKey, input);
  const b = asym.encryptShareKeyForTransfer(recipient.publicKey, input);
  assert.notStrictEqual(a, b);
});

test('paket kunci tidak bisa didekripsi oleh private key pengguna lain atau jika dimodifikasi', async () => {
  const recipient = await asym.generateUserKeyPair();
  const attacker = await asym.generateUserKeyPair();
  const pkg = asym.encryptShareKeyForTransfer(recipient.publicKey, {
    shareId: 'share-xyz',
    shareKey: crypto.randomBytes(32),
  });

  // Pengguna lain (penyerang yang menyadap WhatsApp/Email) gagal membuka paket
  assert.throws(() => asym.decryptShareKeyFromTransfer(attacker.privateKey, pkg));

  // Ciphertext diubah 1 karakter -> OAEP menolak
  const tampered = pkg.slice(0, -2) + (pkg.endsWith('AA') ? 'BB' : 'AA');
  assert.throws(() => asym.decryptShareKeyFromTransfer(recipient.privateKey, tampered));
});

test('computeKeyCheck / verifyKeyCheck memvalidasi kunci & shareId tanpa menyimpan kunci mentah', () => {
  const keyA = crypto.randomBytes(32);
  const keyB = crypto.randomBytes(32);
  const digest = asym.computeKeyCheck(keyA, 'share-1');

  assert.strictEqual(asym.verifyKeyCheck(keyA, 'share-1', digest), true);
  assert.strictEqual(asym.verifyKeyCheck(keyB, 'share-1', digest), false);
  assert.strictEqual(asym.verifyKeyCheck(keyA, 'share-2', digest), false);
});
