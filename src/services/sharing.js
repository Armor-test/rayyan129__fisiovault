const fs = require('fs');
const crypto = require('crypto');
const { pipeline } = require('stream/promises');
const argon2 = require('argon2');

const db = require('../db');
const aes = require('../crypto/aes');
const asym = require('../crypto/asymmetric');
const { seal, open, wrapKey, unwrapKey } = require('../crypto/keywrap');
const vault = require('./vault');

const DEFAULT_EXPIRY_DAYS = 7;
const MAX_EXPIRY_DAYS = 90;
const MAX_NOTE_LENGTH = 300;
const MAX_FILES_PER_SHARE = 50;

function httpError(status, message) {
  return Object.assign(new Error(message), { status });
}

function formatShareRow(row, role) {
  const now = Date.now();
  const expired = Boolean(row.expires_at && row.expires_at < now && (row.status === 'approved' || row.status === 'active'));
  return {
    id: row.id,
    role,
    ownerUsername: row.owner_username,
    requesterUsername: row.requester_username,
    counterpartyFingerprint: role === 'owner' ? row.requester_fingerprint : row.owner_fingerprint,
    status: row.status,
    expired,
    note: row.note,
    fileCount: row.file_count || 0,
    createdAt: row.created_at,
    approvedAt: row.approved_at,
    claimedAt: row.claimed_at,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
  };
}

function getMyKeyInfo(userId) {
  const row = db
    .prepare('SELECT username, public_key, public_key_fingerprint FROM users WHERE id = ?')
    .get(userId);
  if (!row) throw httpError(404, 'Pengguna tidak ditemukan');
  return {
    username: row.username,
    publicKeyFingerprint: row.public_key_fingerprint,
    publicKey: row.public_key,
  };
}

function createShareRequest(requesterId, { ownerUsername, note = '' }) {
  if (typeof ownerUsername !== 'string' || !ownerUsername.trim()) {
    throw httpError(400, 'Username pemilik data wajib diisi');
  }
  if (typeof note !== 'string' || note.length > MAX_NOTE_LENGTH) {
    throw httpError(400, `Catatan maksimal ${MAX_NOTE_LENGTH} karakter`);
  }

  const owner = db
    .prepare('SELECT id, username, public_key_fingerprint FROM users WHERE username = ?')
    .get(ownerUsername.trim());
  if (!owner) {
    throw httpError(404, 'Pengguna tujuan tidak ditemukan');
  }
  if (owner.id === requesterId) {
    throw httpError(400, 'Tidak dapat meminta akses ke data sendiri');
  }

  const requester = db
    .prepare('SELECT id, username, public_key FROM users WHERE id = ?')
    .get(requesterId);
  if (!requester || !requester.public_key) {
    throw httpError(409, 'Akun Anda belum memiliki pasangan kunci asimetris; silakan login ulang');
  }

  const existingPending = db
    .prepare("SELECT id FROM shares WHERE owner_id = ? AND requester_id = ? AND status = 'pending'")
    .get(owner.id, requesterId);
  if (existingPending) {
    throw httpError(409, 'Permintaan ke pengguna ini masih menunggu persetujuan');
  }

  const id = crypto.randomUUID();
  const createdAt = Date.now();
  const cleanNote = note.trim();

  db.prepare(
    `INSERT INTO shares (id, owner_id, requester_id, status, note, created_at)
     VALUES (?, ?, ?, 'pending', ?, ?)`
  ).run(id, owner.id, requesterId, cleanNote, createdAt);

  return {
    id,
    ownerUsername: owner.username,
    requesterUsername: requester.username,
    status: 'pending',
    note: cleanNote,
    createdAt,
  };
}

function listIncoming(ownerId) {
  const rows = db
    .prepare(
      `SELECT s.*,
              o.username AS owner_username,
              o.public_key_fingerprint AS owner_fingerprint,
              r.username AS requester_username,
              r.public_key_fingerprint AS requester_fingerprint,
              (SELECT COUNT(*) FROM share_files sf WHERE sf.share_id = s.id) AS file_count
       FROM shares s
       JOIN users o ON o.id = s.owner_id
       JOIN users r ON r.id = s.requester_id
       WHERE s.owner_id = ?
       ORDER BY s.created_at DESC`
    )
    .all(ownerId);
  return rows.map((row) => formatShareRow(row, 'owner'));
}

function listOutgoing(requesterId) {
  const rows = db
    .prepare(
      `SELECT s.*,
              o.username AS owner_username,
              o.public_key_fingerprint AS owner_fingerprint,
              r.username AS requester_username,
              r.public_key_fingerprint AS requester_fingerprint,
              (SELECT COUNT(*) FROM share_files sf WHERE sf.share_id = s.id) AS file_count
       FROM shares s
       JOIN users o ON o.id = s.owner_id
       JOIN users r ON r.id = s.requester_id
       WHERE s.requester_id = ?
       ORDER BY s.created_at DESC`
    )
    .all(requesterId);
  return rows.map((row) => formatShareRow(row, 'requester'));
}

// Pemilik menyetujui permintaan: membangkitkan kunci simetris acak (K_share),
// membungkus ulang kunci AES tiap file yang dipilih dengan K_share, lalu mengenkripsi
// K_share memakai public key RSA peminta untuk dikirim lewat kanal luar (WhatsApp/Email).
function approveShare(ownerId, shareId, { fileIds, expiresInDays = DEFAULT_EXPIRY_DAYS }) {
  const share = db
    .prepare('SELECT * FROM shares WHERE id = ? AND owner_id = ?')
    .get(shareId, ownerId);
  if (!share) throw httpError(404, 'Permintaan berbagi tidak ditemukan');
  if (share.status !== 'pending') {
    throw httpError(409, 'Permintaan ini sudah diproses sebelumnya');
  }

  if (!Array.isArray(fileIds) || fileIds.length === 0 || fileIds.length > MAX_FILES_PER_SHARE) {
    throw httpError(400, `Pilih 1 hingga ${MAX_FILES_PER_SHARE} dokumen untuk dibagikan`);
  }
  const uniqueIds = [...new Set(fileIds.filter((x) => typeof x === 'string' && x.length > 0))];
  if (uniqueIds.length !== fileIds.length) {
    throw httpError(400, 'Daftar ID dokumen tidak valid');
  }

  const days = Number(expiresInDays);
  if (!Number.isInteger(days) || days < 1 || days > MAX_EXPIRY_DAYS) {
    throw httpError(400, `Masa berlaku harus 1-${MAX_EXPIRY_DAYS} hari`);
  }

  const placeholders = uniqueIds.map(() => '?').join(',');
  const files = db
    .prepare(`SELECT * FROM files WHERE user_id = ? AND id IN (${placeholders})`)
    .all(ownerId, ...uniqueIds);
  if (files.length !== uniqueIds.length) {
    throw httpError(404, 'Sebagian dokumen tidak ditemukan');
  }

  const requester = db
    .prepare('SELECT id, username, public_key, public_key_fingerprint FROM users WHERE id = ?')
    .get(share.requester_id);
  if (!requester || !requester.public_key) {
    throw httpError(409, 'Peminta belum memiliki kunci publik');
  }

  const shareKey = aes.generateKey(); // 32 byte acak khusus satu sesi berbagi
  const approvedAt = Date.now();
  const expiresAt = approvedAt + days * 24 * 60 * 60 * 1000;

  let encryptedKeyPackage;
  try {
    const wrappedEntries = files.map((file) => {
      const fileAesKey = unwrapKey(file.aes_key, `${file.id}:aes`);
      try {
        return {
          fileId: file.id,
          wrappedFileKey: seal(shareKey, fileAesKey, `share:${shareId}:file:${file.id}`),
        };
      } finally {
        fileAesKey.fill(0);
      }
    });

    const keyCheck = asym.computeKeyCheck(shareKey, shareId);
    encryptedKeyPackage = asym.encryptShareKeyForTransfer(requester.public_key, {
      shareId,
      shareKey,
    });

    const saveApproval = db.transaction(() => {
      const insertFile = db.prepare(
        'INSERT INTO share_files (share_id, file_id, wrapped_file_key) VALUES (?, ?, ?)'
      );
      for (const entry of wrappedEntries) {
        insertFile.run(shareId, entry.fileId, entry.wrappedFileKey);
      }
      db.prepare(
        `UPDATE shares
         SET status = 'approved', key_check = ?, approved_at = ?, expires_at = ?
         WHERE id = ?`
      ).run(keyCheck, approvedAt, expiresAt, shareId);
    });
    saveApproval();
  } finally {
    shareKey.fill(0);
  }

  return {
    id: shareId,
    status: 'approved',
    requesterUsername: requester.username,
    requesterFingerprint: requester.public_key_fingerprint,
    fileCount: files.length,
    approvedAt,
    expiresAt,
    encryptedKeyPackage,
  };
}

function rejectShare(ownerId, shareId) {
  const share = db
    .prepare('SELECT id, status FROM shares WHERE id = ? AND owner_id = ?')
    .get(shareId, ownerId);
  if (!share) throw httpError(404, 'Permintaan berbagi tidak ditemukan');
  if (share.status !== 'pending') {
    throw httpError(409, 'Hanya permintaan menunggu yang dapat ditolak');
  }

  db.prepare("UPDATE shares SET status = 'rejected' WHERE id = ?").run(shareId);
  return { id: shareId, status: 'rejected' };
}

// Penerima menempelkan paket kunci terenkripsi yang diterima dari WhatsApp/Email,
// membuka private key-nya dengan password akun, mendekripsi K_share, memverifikasi
// kecocokan, lalu menyimpan K_share secara aman terbungkus AES-256-GCM + AAD di DB.
async function claimShareKey(requesterId, shareId, { encryptedKeyPackage, password }) {
  if (typeof encryptedKeyPackage !== 'string' || !encryptedKeyPackage.trim()) {
    throw httpError(400, 'Paket kunci terenkripsi wajib diisi');
  }
  if (typeof password !== 'string' || !password) {
    throw httpError(400, 'Password akun wajib diisi untuk membuka kunci privat Anda');
  }

  const share = db
    .prepare('SELECT * FROM shares WHERE id = ? AND requester_id = ?')
    .get(shareId, requesterId);
  if (!share) throw httpError(404, 'Permintaan berbagi tidak ditemukan');
  if (share.status === 'active') {
    throw httpError(409, 'Kunci berbagi sudah diklaim sebelumnya');
  }
  if (share.status !== 'approved') {
    throw httpError(409, 'Permintaan berbagi belum disetujui atau sudah dicabut');
  }
  if (share.expires_at && share.expires_at < Date.now()) {
    throw httpError(410, 'Izin berbagi sudah kedaluwarsa');
  }

  const user = db
    .prepare('SELECT id, password_hash, private_key_enc, kek_salt FROM users WHERE id = ?')
    .get(requesterId);
  const ok = await argon2.verify(user.password_hash, password);
  if (!ok) {
    throw httpError(401, 'Password salah');
  }

  let privateKeyPem;
  try {
    privateKeyPem = await asym.decryptPrivateKey(
      user.private_key_enc,
      password,
      user.kek_salt,
      `user:${requesterId}:privkey`
    );
  } catch {
    throw httpError(500, 'Gagal membuka kunci privat pengguna');
  }

  let decoded;
  try {
    decoded = asym.decryptShareKeyFromTransfer(privateKeyPem, encryptedKeyPackage);
  } catch {
    throw httpError(400, 'Paket kunci tidak valid atau bukan ditujukan untuk akun Anda');
  }

  try {
    if (decoded.shareId !== shareId) {
      throw httpError(400, 'Paket kunci ini tidak cocok untuk permintaan berbagi yang dipilih');
    }
    if (!asym.verifyKeyCheck(decoded.shareKey, shareId, share.key_check)) {
      throw httpError(400, 'Kunci simetris tidak cocok dengan izin berbagi');
    }

    const wrappedShareKey = wrapKey(
      decoded.shareKey,
      `share:${shareId}:recipient:${requesterId}`
    );
    const claimedAt = Date.now();

    db.prepare(
      `UPDATE shares
       SET status = 'active', recipient_wrapped_key = ?, claimed_at = ?
       WHERE id = ?`
    ).run(wrappedShareKey, claimedAt, shareId);

    return { id: shareId, status: 'active', claimedAt };
  } finally {
    decoded.shareKey.fill(0);
  }
}

function revokeShare(ownerId, shareId) {
  const share = db
    .prepare('SELECT id, status FROM shares WHERE id = ? AND owner_id = ?')
    .get(shareId, ownerId);
  if (!share) throw httpError(404, 'Izin berbagi tidak ditemukan');
  if (share.status === 'revoked' || share.status === 'rejected') {
    throw httpError(409, 'Izin berbagi sudah tidak aktif');
  }

  const revokedAt = Date.now();
  const doRevoke = db.transaction(() => {
    db.prepare('DELETE FROM share_files WHERE share_id = ?').run(shareId);
    db.prepare(
      `UPDATE shares
       SET status = 'revoked', recipient_wrapped_key = NULL, key_check = NULL, revoked_at = ?
       WHERE id = ?`
    ).run(revokedAt, shareId);
  });
  doRevoke();

  return { id: shareId, status: 'revoked', revokedAt };
}

function loadActiveShare(requesterId, shareId) {
  const share = db
    .prepare(
      `SELECT s.*, o.username AS owner_username
       FROM shares s
       JOIN users o ON o.id = s.owner_id
       WHERE s.id = ? AND s.requester_id = ?`
    )
    .get(shareId, requesterId);
  if (!share) throw httpError(404, 'Izin berbagi tidak ditemukan');
  if (share.status !== 'active' || !share.recipient_wrapped_key) {
    throw httpError(403, 'Akses belum aktif: klaim kunci dari pemilik terlebih dahulu');
  }
  if (share.expires_at && share.expires_at < Date.now()) {
    throw httpError(410, 'Akses berbagi sudah kedaluwarsa');
  }

  const shareKey = unwrapKey(
    share.recipient_wrapped_key,
    `share:${shareId}:recipient:${requesterId}`
  );
  return { share, shareKey };
}

function listSharedFiles(requesterId, shareId) {
  const { share, shareKey } = loadActiveShare(requesterId, shareId);
  try {
    const rows = db
      .prepare(
        `SELECT f.*, sf.wrapped_file_key
         FROM share_files sf
         JOIN files f ON f.id = sf.file_id
         WHERE sf.share_id = ?
         ORDER BY f.created_at DESC`
      )
      .all(shareId);

    const files = rows.map((row) => {
      const fileAesKey = open(shareKey, row.wrapped_file_key, `share:${shareId}:file:${row.id}`);
      try {
        const { name, mime } = JSON.parse(open(fileAesKey, row.meta, `${row.id}:meta`).toString('utf8'));
        return {
          id: row.id,
          kind: row.kind,
          name,
          mime,
          size: row.size,
          createdAt: row.created_at,
        };
      } finally {
        fileAesKey.fill(0);
      }
    });

    return {
      shareId: share.id,
      ownerUsername: share.owner_username,
      expiresAt: share.expires_at,
      files,
    };
  } finally {
    shareKey.fill(0);
  }
}

function prepareSharedDownload(requesterId, shareId, fileId) {
  const { shareKey } = loadActiveShare(requesterId, shareId);
  let fileAesKey;
  try {
    const row = db
      .prepare(
        `SELECT f.*, sf.wrapped_file_key
         FROM share_files sf
         JOIN files f ON f.id = sf.file_id
         WHERE sf.share_id = ? AND sf.file_id = ?`
      )
      .get(shareId, fileId);
    if (!row) throw httpError(404, 'Dokumen bersama tidak ditemukan');

    fileAesKey = open(shareKey, row.wrapped_file_key, `share:${shareId}:file:${row.id}`);
    const meta = JSON.parse(open(fileAesKey, row.meta, `${row.id}:meta`).toString('utf8'));

    return {
      fileId: row.id,
      kind: row.kind,
      name: meta.name,
      mime: meta.mime,
      size: row.size,
      async decryptTo(output) {
        try {
          const verifier = vault.createVerifier(meta.sha256);
          await Promise.all([
            aes.decrypt(
              fs.createReadStream(vault.storagePath(row.id, 'aes')),
              verifier,
              fileAesKey,
              row.aes_iv,
              row.aes_tag
            ),
            pipeline(verifier, output),
          ]);
        } finally {
          fileAesKey.fill(0);
        }
      },
      cleanup() {
        fileAesKey.fill(0);
      },
    };
  } catch (err) {
    if (fileAesKey) fileAesKey.fill(0);
    throw err;
  } finally {
    shareKey.fill(0);
  }
}

module.exports = {
  DEFAULT_EXPIRY_DAYS,
  MAX_EXPIRY_DAYS,
  getMyKeyInfo,
  createShareRequest,
  listIncoming,
  listOutgoing,
  approveShare,
  rejectShare,
  claimShareKey,
  revokeShare,
  listSharedFiles,
  prepareSharedDownload,
};
