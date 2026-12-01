const express = require('express');
const argon2 = require('argon2');
const db = require('../db');
const asym = require('../crypto/asymmetric');
const x509 = require('../crypto/x509');
const { requireAuth } = require('../middleware/auth');
const {
  SESSION_COOKIE,
  createSession,
  destroySession,
  cookieOptions,
} = require('../auth/sessions');

const router = express.Router();

const USERNAME_RE = /^[a-zA-Z0-9_.]{3,32}$/;
const MIN_PASSWORD = 8;
const MAX_PASSWORD = 128; // batas atas supaya hashing tidak bisa dipakai untuk DoS

// Dipakai saat username tidak ditemukan, supaya waktu respons login tetap sama
// dan penyerang tidak bisa menebak username mana yang terdaftar.
const DUMMY_HASH = argon2.hash('dummy-password-for-timing');

function validCredentials(username, password) {
  return (
    typeof username === 'string' &&
    typeof password === 'string' &&
    USERNAME_RE.test(username) &&
    password.length >= MIN_PASSWORD &&
    password.length <= MAX_PASSWORD
  );
}

async function provisionUserKeys(userId, username, password) {
  const { publicKey, privateKey, fingerprint } = await asym.generateUserKeyPair();
  const { encryptedPrivateKey, salt } = await asym.encryptPrivateKey(
    privateKey,
    password,
    `user:${userId}:privkey`
  );
  const { pem: signingCert } = x509.createSelfSignedCert({
    publicKeyPem: publicKey,
    privateKeyPem: privateKey,
    commonName: username,
  });
  db.prepare(
    `UPDATE users
     SET public_key = ?, public_key_fingerprint = ?, private_key_enc = ?, kek_salt = ?, signing_cert = ?
     WHERE id = ?`
  ).run(publicKey, fingerprint, encryptedPrivateKey, salt, signingCert, userId);
}

router.post('/register', async (req, res) => {
  const { username, password } = req.body || {};
  if (!validCredentials(username, password)) {
    return res.status(400).json({
      error: `Username 3-32 karakter (huruf, angka, _ .), password ${MIN_PASSWORD}-${MAX_PASSWORD} karakter`,
    });
  }

  const passwordHash = await argon2.hash(password, { type: argon2.argon2id });
  let userId;
  try {
    const info = db
      .prepare('INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)')
      .run(username, passwordHash, Date.now());
    userId = Number(info.lastInsertRowid);
  } catch (err) {
    if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).json({ error: 'Username sudah dipakai' });
    }
    throw err;
  }

  try {
    await provisionUserKeys(userId, username, password);
  } catch (err) {
    db.prepare('DELETE FROM users WHERE id = ?').run(userId);
    throw err;
  }

  res.status(201).json({ username });
});

router.post('/login', async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string' || password.length > MAX_PASSWORD) {
    return res.status(400).json({ error: 'Username dan password wajib diisi' });
  }

  const user = db
    .prepare('SELECT id, username, password_hash, public_key, private_key_enc FROM users WHERE username = ?')
    .get(username);
  const ok = await argon2.verify(user ? user.password_hash : await DUMMY_HASH, password);
  if (!user || !ok) {
    // Pesan sama untuk username salah & password salah.
    return res.status(401).json({ error: 'Username atau password salah' });
  }

  // Migrasi otomatis akun lama dari Tugas 1 yang belum punya pasangan kunci asimetris.
  if (!user.public_key || !user.private_key_enc) {
    await provisionUserKeys(user.id, user.username, password);
  }

  // Selalu buat token baru saat login (mencegah session fixation).
  destroySession(req.cookies[SESSION_COOKIE]);
  res.cookie(SESSION_COOKIE, createSession(user.id), cookieOptions());
  res.json({ username: user.username });
});

router.post('/logout', (req, res) => {
  destroySession(req.cookies[SESSION_COOKIE]);
  res.clearCookie(SESSION_COOKIE, { ...cookieOptions(), maxAge: undefined });
  res.status(204).end();
});

router.get('/me', requireAuth, (req, res) => {
  res.json({ username: req.user.username });
});

module.exports = router;
