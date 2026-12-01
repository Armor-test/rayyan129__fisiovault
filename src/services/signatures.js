const path = require('path');
const { Readable, Writable } = require('stream');
const argon2 = require('argon2');

const db = require('../db');
const asym = require('../crypto/asymmetric');
const x509 = require('../crypto/x509');
const pdfsig = require('../crypto/pdfsig');
const vault = require('./vault');
const sharing = require('./sharing');

const MAX_SIGN_PDF_BYTES = 50 * 1024 * 1024; // 50 MB (batas aman memori untuk parsing PDF)
const MAX_REASON_LENGTH = 200;

function httpError(status, message) {
  return Object.assign(new Error(message), { status });
}

function pemToDer(pem) {
  const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  return Buffer.from(b64, 'base64');
}

function collectBuffer(maxBytes) {
  const chunks = [];
  let total = 0;
  const out = new Writable({
    write(chunk, _enc, cb) {
      total += chunk.length;
      if (total > maxBytes) {
        return cb(httpError(413, `Ukuran PDF melebihi batas ${Math.round(maxBytes / (1024 * 1024))} MB`));
      }
      chunks.push(chunk);
      cb();
    },
  });
  out.toBuffer = () => Buffer.concat(chunks);
  return out;
}

// Memastikan pengguna memiliki pasangan kunci RSA-2048 dan sertifikat X.509 v3.
// Jika belum ada (mis. akun lama sebelum Tugas 2/3), otomatis dibangkitkan.
async function ensureSigningIdentity(userId, password) {
  if (typeof password !== 'string' || !password) {
    throw httpError(400, 'Password akun wajib diisi untuk mengakses kunci penandatanganan');
  }

  const user = db
    .prepare(
      `SELECT id, username, password_hash, public_key, public_key_fingerprint,
              private_key_enc, kek_salt, signing_cert
       FROM users WHERE id = ?`
    )
    .get(userId);
  if (!user) throw httpError(404, 'Pengguna tidak ditemukan');

  const ok = await argon2.verify(user.password_hash, password);
  if (!ok) throw httpError(401, 'Password salah');

  let publicKey = user.public_key;
  let fingerprint = user.public_key_fingerprint;
  let privateKey;
  let signingCert = user.signing_cert;
  let generatedKeyPair = false;
  let generatedCert = false;

  if (!publicKey || !user.private_key_enc || !user.kek_salt) {
    const kp = await asym.generateUserKeyPair();
    publicKey = kp.publicKey;
    privateKey = kp.privateKey;
    fingerprint = kp.fingerprint;
    const { encryptedPrivateKey, salt } = await asym.encryptPrivateKey(
      privateKey,
      password,
      `user:${user.id}:privkey`
    );
    const cert = x509.createSelfSignedCert({
      publicKeyPem: publicKey,
      privateKeyPem: privateKey,
      commonName: user.username,
    });
    signingCert = cert.pem;
    db.prepare(
      `UPDATE users
       SET public_key = ?, public_key_fingerprint = ?, private_key_enc = ?, kek_salt = ?, signing_cert = ?
       WHERE id = ?`
    ).run(publicKey, fingerprint, encryptedPrivateKey, salt, signingCert, user.id);
    generatedKeyPair = true;
    generatedCert = true;
  } else {
    try {
      privateKey = await asym.decryptPrivateKey(
        user.private_key_enc,
        password,
        user.kek_salt,
        `user:${user.id}:privkey`
      );
    } catch {
      throw httpError(500, 'Gagal membuka kunci privat pengguna');
    }

    if (!signingCert) {
      const cert = x509.createSelfSignedCert({
        publicKeyPem: publicKey,
        privateKeyPem: privateKey,
        commonName: user.username,
      });
      signingCert = cert.pem;
      db.prepare('UPDATE users SET signing_cert = ? WHERE id = ?').run(signingCert, user.id);
      generatedCert = true;
    }
  }

  return {
    userId: user.id,
    username: user.username,
    publicKey,
    fingerprint,
    privateKey,
    certDer: pemToDer(signingCert),
    certPem: signingCert,
    generatedKeyPair,
    generatedCert,
  };
}

function getSigningCertificate(userId) {
  const row = db
    .prepare('SELECT username, public_key_fingerprint, signing_cert FROM users WHERE id = ?')
    .get(userId);
  if (!row) throw httpError(404, 'Pengguna tidak ditemukan');
  return {
    username: row.username,
    hasKeyPair: Boolean(row.public_key_fingerprint),
    hasCertificate: Boolean(row.signing_cert),
    publicKeyFingerprint: row.public_key_fingerprint,
    certificatePem: row.signing_cert,
  };
}

function enrichVerification(result) {
  if (!result.signed || !result.publicKeyFingerprint) return result;
  const owner = db
    .prepare('SELECT username FROM users WHERE public_key_fingerprint = ?')
    .get(result.publicKeyFingerprint);
  const registeredSigner = owner ? owner.username : null;
  const identityMatchesAccount = Boolean(
    registeredSigner &&
      result.subjectCN &&
      registeredSigner.toLowerCase() === result.subjectCN.toLowerCase()
  );
  return {
    ...result,
    registeredSigner,
    identityMatchesAccount,
  };
}

function buildSignedFilename(originalName) {
  const ext = path.extname(originalName);
  const base = path.basename(originalName, ext);
  if (base.toLowerCase().endsWith('-signed')) return `${base}${ext}`;
  return `${base}-signed.pdf`;
}

// Menandatangani PDF milik pengguna menggunakan kunci privatnya sendiri, menyematkan
// CMS SignedData di dalam PDF, lalu menyimpan hasilnya terenkripsi (AES/DES/RC4) di vault.
async function signStoredPdf(userId, fileRow, { password, reason = 'Disahkan melalui FisioVault' }) {
  const meta = vault.readMeta(fileRow);
  if (meta.mime !== 'application/pdf') {
    throw httpError(400, 'Hanya dokumen PDF yang dapat ditandatangani secara digital');
  }
  if (fileRow.size > MAX_SIGN_PDF_BYTES) {
    throw httpError(413, 'Ukuran PDF terlalu besar untuk ditandatangani (maks. 50 MB)');
  }
  if (typeof reason !== 'string' || reason.length > MAX_REASON_LENGTH) {
    throw httpError(400, `Alasan penandatanganan maksimal ${MAX_REASON_LENGTH} karakter`);
  }

  const identity = await ensureSigningIdentity(userId, password);

  const collector = collectBuffer(MAX_SIGN_PDF_BYTES);
  await vault.decryptTo(fileRow, 'aes', collector);
  const pdfBuffer = collector.toBuffer();

  let signedBuffer;
  try {
    signedBuffer = await pdfsig.signPdf(pdfBuffer, {
      privateKeyPem: identity.privateKey,
      certDer: identity.certDer,
      signerName: identity.username,
      reason: reason.trim() || 'Disahkan melalui FisioVault',
    });
  } catch (err) {
    throw httpError(400, `Gagal menandatangani PDF: ${err.message}`);
  }

  const signedName = buildSignedFilename(meta.name);
  const stored = await vault.storeFile(userId, Readable.from([signedBuffer]), {
    kind: 'upload',
    name: signedName,
    mime: 'application/pdf',
  });

  const verification = enrichVerification(pdfsig.verifyPdfSignature(signedBuffer));
  return { file: stored, verification };
}

async function verifyStoredPdf(fileRow) {
  const meta = vault.readMeta(fileRow);
  if (meta.mime !== 'application/pdf') {
    throw httpError(400, 'Hanya dokumen PDF yang dapat diverifikasi tanda tangannya');
  }
  const collector = collectBuffer(MAX_SIGN_PDF_BYTES);
  await vault.decryptTo(fileRow, 'aes', collector);
  return enrichVerification(pdfsig.verifyPdfSignature(collector.toBuffer()));
}

async function verifySharedPdf(requesterId, shareId, fileId) {
  const access = sharing.prepareSharedDownload(requesterId, shareId, fileId);
  if (access.mime !== 'application/pdf') {
    access.cleanup();
    throw httpError(400, 'Hanya dokumen PDF yang dapat diverifikasi tanda tangannya');
  }
  const collector = collectBuffer(MAX_SIGN_PDF_BYTES);
  await access.decryptTo(collector);
  return enrichVerification(pdfsig.verifyPdfSignature(collector.toBuffer()));
}

function verifyUploadedPdfBuffer(pdfBuffer) {
  try {
    return enrichVerification(pdfsig.verifyPdfSignature(pdfBuffer));
  } catch (err) {
    throw httpError(400, err.message);
  }
}

module.exports = {
  MAX_SIGN_PDF_BYTES,
  ensureSigningIdentity,
  getSigningCertificate,
  signStoredPdf,
  verifyStoredPdf,
  verifySharedPdf,
  verifyUploadedPdfBuffer,
};
