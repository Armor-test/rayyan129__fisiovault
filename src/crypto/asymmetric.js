const crypto = require('crypto');
const { promisify } = require('util');
const { seal, open } = require('./keywrap');

const generateKeyPairAsync = promisify(crypto.generateKeyPair);
const scryptAsync = promisify(crypto.scrypt);

// RSA-2048 + OAEP-SHA256 untuk melindungi kunci simetris (32 byte) selama
// pengiriman lewat kanal luar (WhatsApp/Email). OAEP bersifat probabilistik
// (hasil enkripsi berbeda tiap kali) dan tahan serangan chosen-ciphertext (IND-CCA2),
// berbeda dari PKCS#1 v1.5 yang rentan serangan Bleichenbacher.
const RSA_MODULUS_LENGTH = 2048;
const OAEP_HASH = 'sha256';
const KEK_SALT_LENGTH = 32;
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 };
const SHARE_KEY_LENGTH = 32;
const PACKAGE_PREFIX = 'FISIOVAULT-KEY-V1:';

async function generateUserKeyPair() {
  const { publicKey, privateKey } = await generateKeyPairAsync('rsa', {
    modulusLength: RSA_MODULUS_LENGTH,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return {
    publicKey,
    privateKey,
    fingerprint: fingerprintPublicKey(publicKey),
  };
}

// Sidik jari (SHA-256) atas bentuk DER kanonik public key.
// Dipakai agar pemilik & penerima dapat memverifikasi keaslian public key
// di luar aplikasi (mencegah serangan MITM / pemalsuan kunci).
function fingerprintPublicKey(publicKeyPem) {
  const der = crypto.createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(der).digest('hex');
}

async function deriveKek(password, salt) {
  return scryptAsync(password, salt, 32, SCRYPT_PARAMS);
}

// Private key user tidak pernah disimpan mentah di DB: dibungkus AES-256-GCM
// memakai KEK turunan password user (scrypt + salt acak) dan diikat ke AAD.
// Dengan begini, kebocoran DB + master key server pun tidak cukup untuk
// membuka private key user tanpa mengetahui password akunnya.
async function encryptPrivateKey(privateKeyPem, password, aad) {
  const salt = crypto.randomBytes(KEK_SALT_LENGTH);
  const kek = await deriveKek(password, salt);
  const encryptedPrivateKey = seal(kek, Buffer.from(privateKeyPem, 'utf8'), aad);
  return { encryptedPrivateKey, salt };
}

async function decryptPrivateKey(encryptedPrivateKey, password, salt, aad) {
  const kek = await deriveKek(password, salt);
  return open(kek, encryptedPrivateKey, aad).toString('utf8');
}

// Enkripsi kunci simetris berbagi (32 byte) + shareId memakai public key penerima.
// Mengikat shareId di dalam ciphertext mencegah paket kunci dari satu share
// dipakai ulang (replay/substitution) pada share lain.
function encryptShareKeyForTransfer(publicKeyPem, { shareId, shareKey }) {
  if (typeof shareId !== 'string' || !shareId) {
    throw new Error('shareId wajib diisi');
  }
  if (!Buffer.isBuffer(shareKey) || shareKey.length !== SHARE_KEY_LENGTH) {
    throw new Error('shareKey harus Buffer 32 byte');
  }

  const payload = Buffer.from(
    JSON.stringify({ v: 1, shareId, key: shareKey.toString('base64') }),
    'utf8'
  );

  const ciphertext = crypto.publicEncrypt(
    {
      key: publicKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: OAEP_HASH,
    },
    payload
  );

  return `${PACKAGE_PREFIX}${ciphertext.toString('base64')}`;
}

// Dekripsi paket kunci yang diterima dari kanal luar memakai private key penerima.
// Whitespace/baris baru dari copy-paste WhatsApp/Email dibersihkan otomatis.
function decryptShareKeyFromTransfer(privateKeyPem, keyPackage) {
  if (typeof keyPackage !== 'string') {
    throw new Error('Format paket kunci tidak valid');
  }
  const cleaned = keyPackage.replace(/\s+/g, '');
  if (!cleaned.startsWith(PACKAGE_PREFIX)) {
    throw new Error('Paket kunci harus diawali FISIOVAULT-KEY-V1:');
  }

  const b64 = cleaned.slice(PACKAGE_PREFIX.length);
  if (!b64 || !/^[A-Za-z0-9+/]+=*$/.test(b64)) {
    throw new Error('Encoding Base64 paket kunci tidak valid');
  }

  const ciphertext = Buffer.from(b64, 'base64');
  const plaintext = crypto.privateDecrypt(
    {
      key: privateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: OAEP_HASH,
    },
    ciphertext
  );

  let parsed;
  try {
    parsed = JSON.parse(plaintext.toString('utf8'));
  } catch {
    throw new Error('Isi paket kunci rusak');
  }

  if (parsed.v !== 1 || typeof parsed.shareId !== 'string' || typeof parsed.key !== 'string') {
    throw new Error('Struktur paket kunci tidak dikenal');
  }

  const shareKey = Buffer.from(parsed.key, 'base64');
  if (shareKey.length !== SHARE_KEY_LENGTH) {
    throw new Error('Panjang kunci simetris tidak valid');
  }

  return { shareId: parsed.shareId, shareKey };
}

// HMAC-SHA256 satu arah untuk memverifikasi kecocokan shareKey saat diklaim
// tanpa pernah menyimpan shareKey dalam bentuk plaintext di database.
function computeKeyCheck(shareKey, shareId) {
  return crypto
    .createHmac('sha256', shareKey)
    .update(`fisiovault:share-check:${shareId}`)
    .digest();
}

function verifyKeyCheck(shareKey, shareId, expectedDigest) {
  const actual = computeKeyCheck(shareKey, shareId);
  return (
    Buffer.isBuffer(expectedDigest) &&
    actual.length === expectedDigest.length &&
    crypto.timingSafeEqual(actual, expectedDigest)
  );
}

module.exports = {
  RSA_MODULUS_LENGTH,
  PACKAGE_PREFIX,
  generateUserKeyPair,
  fingerprintPublicKey,
  encryptPrivateKey,
  decryptPrivateKey,
  encryptShareKeyForTransfer,
  decryptShareKeyFromTransfer,
  computeKeyCheck,
  verifyKeyCheck,
};
