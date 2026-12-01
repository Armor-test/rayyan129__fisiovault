const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');

// DB_PATH=':memory:' dipakai tes supaya tidak menyentuh database asli.
const DB_PATH = process.env.DB_PATH || path.join(__dirname, '..', '..', 'data', 'fisiovault.db');

if (DB_PATH !== ':memory:') {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
}

const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    username               TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash          TEXT NOT NULL,
    public_key             TEXT,
    public_key_fingerprint TEXT,
    private_key_enc        BLOB,
    kek_salt               BLOB,
    signing_cert           TEXT,
    created_at             INTEGER NOT NULL
  );

  -- Yang disimpan hanya SHA-256 dari token sesi, bukan token aslinya.
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );

  -- Satu baris = satu dokumen, disimpan 3x (AES, DES, RC4) di storage/<id>.<algo>.
  -- Kolom *_key berisi kunci per file yang DIBUNGKUS master key (bukan kunci mentah).
  -- meta = {nama file, mime, sha256 plaintext} terenkripsi AES-GCM.
  CREATE TABLE IF NOT EXISTS files (
    id         TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('upload', 'form')),
    size       INTEGER NOT NULL,
    meta       BLOB NOT NULL,
    aes_key    BLOB NOT NULL,
    aes_iv     BLOB NOT NULL,
    aes_tag    BLOB NOT NULL,
    des_key    BLOB NOT NULL,
    des_iv     BLOB NOT NULL,
    rc4_key    BLOB NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_files_user ON files(user_id);

  -- Permintaan & izin berbagi data antar pengguna (Tugas 2).
  -- key_check = HMAC-SHA256(K_share, shareId) untuk validasi tanpa simpan K_share mentah.
  -- recipient_wrapped_key = K_share dibungkus master key (diisi hanya setelah penerima
  -- mendekripsi paket kunci RSA yang dikirim lewat kanal luar, mis. WhatsApp/Email).
  CREATE TABLE IF NOT EXISTS shares (
    id                    TEXT PRIMARY KEY,
    owner_id              INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    requester_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status                TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'active', 'rejected', 'revoked')),
    note                  TEXT NOT NULL DEFAULT '',
    key_check             BLOB,
    recipient_wrapped_key BLOB,
    created_at            INTEGER NOT NULL,
    approved_at           INTEGER,
    claimed_at            INTEGER,
    expires_at            INTEGER,
    revoked_at            INTEGER
  );
  CREATE INDEX IF NOT EXISTS idx_shares_owner ON shares(owner_id);
  CREATE INDEX IF NOT EXISTS idx_shares_requester ON shares(requester_id);

  -- Setiap file yang dibagikan dalam suatu share memiliki kunci AES-nya dibungkus
  -- ulang menggunakan K_share (AES-256-GCM + AAD), tanpa menduplikasi file di storage/.
  CREATE TABLE IF NOT EXISTS share_files (
    share_id         TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    file_id          TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    wrapped_file_key BLOB NOT NULL,
    PRIMARY KEY (share_id, file_id)
  );
`);

// Migrasi aman untuk database Tugas 1 yang sudah ada sebelum kolom kunci asimetris ditambah.
const userCols = new Set(db.prepare('PRAGMA table_info(users)').all().map((c) => c.name));
for (const [col, type] of [
  ['public_key', 'TEXT'],
  ['public_key_fingerprint', 'TEXT'],
  ['private_key_enc', 'BLOB'],
  ['kek_salt', 'BLOB'],
  ['signing_cert', 'TEXT'],
]) {
  if (!userCols.has(col)) {
    db.exec(`ALTER TABLE users ADD COLUMN ${col} ${type}`);
  }
}

module.exports = db;
