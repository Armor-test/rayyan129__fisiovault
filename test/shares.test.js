const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const tmpStorage = fs.mkdtempSync(path.join(os.tmpdir(), 'fisiovault-shares-'));
process.env.DB_PATH = ':memory:';
process.env.STORAGE_DIR = tmpStorage;
process.env.FISIOVAULT_MASTER_KEY = crypto.randomBytes(32).toString('hex');

const test = require('node:test');
const assert = require('node:assert');

const app = require('../src/app');
const db = require('../src/db');

let server;
let base;

test.before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://localhost:${server.address().port}`;
});

test.after(() => {
  server.close();
  fs.rmSync(tmpStorage, { recursive: true, force: true });
});

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

async function registerAndLogin(username, password = 'password-kuat-123') {
  const reg = await fetch(`${base}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  assert.strictEqual(reg.status, 201);
  const res = await fetch(`${base}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  assert.strictEqual(res.status, 200);
  return res.headers.get('set-cookie').split(';')[0];
}

function api(urlPath, { method = 'GET', cookie, body } = {}) {
  return fetch(`${base}${urlPath}`, {
    method,
    headers: {
      ...(cookie && { Cookie: cookie }),
      ...(body !== undefined && { 'Content-Type': 'application/json' }),
    },
    ...(body !== undefined && { body: JSON.stringify(body) }),
  });
}

async function uploadBuffer(cookie, filename, buffer) {
  const form = new FormData();
  form.append('file', new Blob([buffer]), filename);
  const res = await fetch(`${base}/files`, {
    method: 'POST',
    headers: { Cookie: cookie },
    body: form,
  });
  assert.strictEqual(res.status, 201);
  return res.json();
}

test('alur lengkap berbagi data: request -> approve -> kirim kunci RSA -> claim -> unduh gambar, dokumen & form', async () => {
  const passPasien = 'pasien-rahasia-1';
  const passFisio = 'fisio-rahasia-2';
  const cookiePasien = await registerAndLogin('pasien_budi', passPasien);
  const cookieFisio = await registerAndLogin('fisio_sari', passFisio);

  // Pasien unggah 3 data: gambar rontgen (PNG), dokumen rujukan (PDF), data pribadi (form), plus 1 KTP yang TIDAK dibagikan
  const imgBytes = crypto.randomBytes(32 * 1024);
  const pdfBytes = Buffer.from('%PDF-1.4\nSurat rujukan fisioterapi lutut kanan\n%%EOF');
  const ktpBytes = crypto.randomBytes(8 * 1024);

  const imgFile = await uploadBuffer(cookiePasien, 'rontgen-lutut.png', imgBytes);
  const pdfFile = await uploadBuffer(cookiePasien, 'surat-rujukan.pdf', pdfBytes);
  const ktpFile = await uploadBuffer(cookiePasien, 'ktp-pribadi.jpg', ktpBytes);

  const formPayload = {
    nama: 'Budi Santoso',
    tanggal_lahir: '1990-05-12',
    no_hp: '081234567890',
    alamat: 'Jl. Teknik Informatika, Surabaya',
    no_bpjs: '0001234567890',
    diagnosis: 'Cedera ACL pasca rekonstruksi',
  };
  const formRes = await api('/files/form', { method: 'POST', cookie: cookiePasien, body: formPayload });
  assert.strictEqual(formRes.status, 201);
  const formFile = await formRes.json();

  // 1. Fisioterapis melihat fingerprint kuncinya & mengajukan permintaan akses ke pasien
  const keyInfo = await (await api('/shares/my-key', { cookie: cookieFisio })).json();
  assert.match(keyInfo.publicKeyFingerprint, /^[0-9a-f]{64}$/);

  const reqRes = await api('/shares/request', {
    method: 'POST',
    cookie: cookieFisio,
    body: { ownerUsername: 'pasien_budi', note: 'Evaluasi terapi di Klinik B' },
  });
  assert.strictEqual(reqRes.status, 201);
  const created = await reqRes.json();
  assert.strictEqual(created.status, 'pending');

  // Sebelum disetujui, fisioterapis tidak boleh lihat file
  assert.strictEqual((await api(`/shares/${created.id}/files`, { cookie: cookieFisio })).status, 403);

  // 2. Pasien menyetujui hanya rontgen, rujukan, dan data pribadi (KTP tidak dibagikan)
  const approveRes = await api(`/shares/${created.id}/approve`, {
    method: 'POST',
    cookie: cookiePasien,
    body: { fileIds: [imgFile.id, pdfFile.id, formFile.id], expiresInDays: 7 },
  });
  assert.strictEqual(approveRes.status, 200);
  const approved = await approveRes.json();
  assert.strictEqual(approved.status, 'approved');
  assert.ok(approved.encryptedKeyPackage.startsWith('FISIOVAULT-KEY-V1:'));
  assert.strictEqual(approved.requesterFingerprint, keyInfo.publicKeyFingerprint);

  // Pastikan sebelum klaim kunci out-of-band: recipient_wrapped_key masih NULL & akses tetap ditolak!
  const rowBeforeClaim = db.prepare('SELECT status, recipient_wrapped_key FROM shares WHERE id = ?').get(created.id);
  assert.strictEqual(rowBeforeClaim.status, 'approved');
  assert.strictEqual(rowBeforeClaim.recipient_wrapped_key, null);
  assert.strictEqual((await api(`/shares/${created.id}/files`, { cookie: cookieFisio })).status, 403);

  // 3. Password salah saat klaim -> 401; paket rusak -> 400
  const wrongPass = await api(`/shares/${created.id}/claim`, {
    method: 'POST',
    cookie: cookieFisio,
    body: { encryptedKeyPackage: approved.encryptedKeyPackage, password: 'password-salah' },
  });
  assert.strictEqual(wrongPass.status, 401);

  const badPkg = await api(`/shares/${created.id}/claim`, {
    method: 'POST',
    cookie: cookieFisio,
    body: { encryptedKeyPackage: 'FISIOVAULT-KEY-V1:AAAA', password: passFisio },
  });
  assert.strictEqual(badPkg.status, 400);

  // 4. Fisioterapis mengklaim paket kunci yang diterima via WhatsApp/Email dengan passwordnya
  const claimRes = await api(`/shares/${created.id}/claim`, {
    method: 'POST',
    cookie: cookieFisio,
    body: { encryptedKeyPackage: approved.encryptedKeyPackage, password: passFisio },
  });
  assert.strictEqual(claimRes.status, 200);
  assert.strictEqual((await claimRes.json()).status, 'active');

  // Kunci simetris tersimpan aman terbungkus AES-256-GCM (IV 12 + tag 16 + ciphertext 32 = 60 byte)
  const rowAfterClaim = db.prepare('SELECT recipient_wrapped_key FROM shares WHERE id = ?').get(created.id);
  assert.ok(Buffer.isBuffer(rowAfterClaim.recipient_wrapped_key));
  assert.strictEqual(rowAfterClaim.recipient_wrapped_key.length, 12 + 16 + 32);

  // 5. Fisioterapis melihat daftar file bersama (hanya 3 file, KTP tidak muncul)
  const listRes = await api(`/shares/${created.id}/files`, { cookie: cookieFisio });
  assert.strictEqual(listRes.status, 200);
  const shared = await listRes.json();
  assert.strictEqual(shared.files.length, 3);
  assert.ok(!shared.files.some((f) => f.id === ktpFile.id));

  // 6. Unduh & verifikasi gambar (inline), PDF, dan form data pribadi
  const dlImg = await api(`/shares/${created.id}/files/${imgFile.id}/download?inline=1`, { cookie: cookieFisio });
  assert.strictEqual(dlImg.status, 200);
  assert.match(dlImg.headers.get('content-disposition'), /^inline;/);
  assert.strictEqual(sha256(Buffer.from(await dlImg.arrayBuffer())), sha256(imgBytes));

  const dlPdf = await api(`/shares/${created.id}/files/${pdfFile.id}/download`, { cookie: cookieFisio });
  assert.strictEqual(dlPdf.status, 200);
  assert.strictEqual(sha256(Buffer.from(await dlPdf.arrayBuffer())), sha256(pdfBytes));

  const dlForm = await api(`/shares/${created.id}/files/${formFile.id}/download?inline=1`, { cookie: cookieFisio });
  assert.strictEqual(dlForm.status, 200);
  assert.deepStrictEqual(await dlForm.json(), formPayload);

  // File KTP yang tidak dibagikan tidak bisa diunduh lewat share ini
  const dlKtp = await api(`/shares/${created.id}/files/${ktpFile.id}/download`, { cookie: cookieFisio });
  assert.strictEqual(dlKtp.status, 404);
});

test('isolasi pengguna, anti-replay paket kunci, dan AAD binding pada kunci tersimpan', async () => {
  const cookieOwner = await registerAndLogin('pemilik_iso', 'owner-pass-123');
  const cookieReq = await registerAndLogin('peminta_iso', 'req-pass-12345');
  const cookieAttacker = await registerAndLogin('penyerang_iso', 'atk-pass-12345');

  const doc = await uploadBuffer(cookieOwner, 'catatan.pdf', Buffer.from('%PDF-1.4 rahasia'));

  // Buat Share 1 & setujui
  const s1 = await (
    await api('/shares/request', {
      method: 'POST',
      cookie: cookieReq,
      body: { ownerUsername: 'pemilik_iso', note: 'Share 1' },
    })
  ).json();
  const app1 = await (
    await api(`/shares/${s1.id}/approve`, {
      method: 'POST',
      cookie: cookieOwner,
      body: { fileIds: [doc.id] },
    })
  ).json();

  // Penyerang (user C) tidak bisa menyetujui, mengklaim, melihat, atau mencabut share A->B
  assert.strictEqual(
    (await api(`/shares/${s1.id}/claim`, {
      method: 'POST',
      cookie: cookieAttacker,
      body: { encryptedKeyPackage: app1.encryptedKeyPackage, password: 'atk-pass-12345' },
    })).status,
    404
  );
  assert.strictEqual((await api(`/shares/${s1.id}/revoke`, { method: 'POST', cookie: cookieAttacker })).status, 404);

  // Buat Share 2 & setujui
  const s2 = await (
    await api('/shares/request', {
      method: 'POST',
      cookie: cookieReq,
      body: { ownerUsername: 'pemilik_iso', note: 'Share 2' },
    })
  ).json();
  const app2 = await (
    await api(`/shares/${s2.id}/approve`, {
      method: 'POST',
      cookie: cookieOwner,
      body: { fileIds: [doc.id] },
    })
  ).json();

  // Anti-replay: paket kunci Share 1 ditempel ke Share 2 -> ditolak 400!
  const replay = await api(`/shares/${s2.id}/claim`, {
    method: 'POST',
    cookie: cookieReq,
    body: { encryptedKeyPackage: app1.encryptedKeyPackage, password: 'req-pass-12345' },
  });
  assert.strictEqual(replay.status, 400);

  // Klaim Share 1 & Share 2 secara sah
  assert.strictEqual(
    (await api(`/shares/${s1.id}/claim`, {
      method: 'POST',
      cookie: cookieReq,
      body: { encryptedKeyPackage: app1.encryptedKeyPackage, password: 'req-pass-12345' },
    })).status,
    200
  );
  assert.strictEqual(
    (await api(`/shares/${s2.id}/claim`, {
      method: 'POST',
      cookie: cookieReq,
      body: { encryptedKeyPackage: app2.encryptedKeyPackage, password: 'req-pass-12345' },
    })).status,
    200
  );

  // Simulasi manipulasi DB: tukar recipient_wrapped_key Share 1 ke Share 2 -> AAD menolak!
  const k1 = db.prepare('SELECT recipient_wrapped_key FROM shares WHERE id = ?').get(s1.id).recipient_wrapped_key;
  db.prepare('UPDATE shares SET recipient_wrapped_key = ? WHERE id = ?').run(k1, s2.id);
  assert.strictEqual((await api(`/shares/${s2.id}/files`, { cookie: cookieReq })).status, 500);
});

test('pencabutan akses (revoke) dan kedaluwarsa langsung memutus akses penerima', async () => {
  const cookieOwner = await registerAndLogin('pemilik_rev', 'owner-pass-123');
  const cookieReq = await registerAndLogin('peminta_rev', 'req-pass-12345');
  const doc = await uploadBuffer(cookieOwner, 'program.docx', Buffer.from('isi program latihan'));

  // Uji revoke
  const s1 = await (
    await api('/shares/request', {
      method: 'POST',
      cookie: cookieReq,
      body: { ownerUsername: 'pemilik_rev' },
    })
  ).json();
  const app1 = await (
    await api(`/shares/${s1.id}/approve`, {
      method: 'POST',
      cookie: cookieOwner,
      body: { fileIds: [doc.id] },
    })
  ).json();
  await api(`/shares/${s1.id}/claim`, {
    method: 'POST',
    cookie: cookieReq,
    body: { encryptedKeyPackage: app1.encryptedKeyPackage, password: 'req-pass-12345' },
  });
  assert.strictEqual((await api(`/shares/${s1.id}/files`, { cookie: cookieReq })).status, 200);

  const rev = await api(`/shares/${s1.id}/revoke`, { method: 'POST', cookie: cookieOwner });
  assert.strictEqual(rev.status, 200);

  // Kunci terbungkus & daftar file bersama langsung dihapus dari DB
  const row = db.prepare('SELECT status, recipient_wrapped_key, key_check FROM shares WHERE id = ?').get(s1.id);
  assert.strictEqual(row.status, 'revoked');
  assert.strictEqual(row.recipient_wrapped_key, null);
  assert.strictEqual(row.key_check, null);
  assert.strictEqual(db.prepare('SELECT COUNT(*) AS c FROM share_files WHERE share_id = ?').get(s1.id).c, 0);
  assert.strictEqual((await api(`/shares/${s1.id}/files`, { cookie: cookieReq })).status, 403);

  // Uji kedaluwarsa (410)
  const s2 = await (
    await api('/shares/request', {
      method: 'POST',
      cookie: cookieReq,
      body: { ownerUsername: 'pemilik_rev' },
    })
  ).json();
  const app2 = await (
    await api(`/shares/${s2.id}/approve`, {
      method: 'POST',
      cookie: cookieOwner,
      body: { fileIds: [doc.id] },
    })
  ).json();
  await api(`/shares/${s2.id}/claim`, {
    method: 'POST',
    cookie: cookieReq,
    body: { encryptedKeyPackage: app2.encryptedKeyPackage, password: 'req-pass-12345' },
  });
  db.prepare('UPDATE shares SET expires_at = ? WHERE id = ?').run(Date.now() - 1000, s2.id);
  assert.strictEqual((await api(`/shares/${s2.id}/files`, { cookie: cookieReq })).status, 410);
});

test('validasi permintaan: tidak bisa minta ke diri sendiri, tidak bisa duplikat pending, bisa ditolak pemilik', async () => {
  const cookieA = await registerAndLogin('user_val_a', 'pass-kuat-1234');
  const cookieB = await registerAndLogin('user_val_b', 'pass-kuat-1234');

  assert.strictEqual(
    (await api('/shares/request', { method: 'POST', cookie: cookieA, body: { ownerUsername: 'user_val_a' } })).status,
    400
  );

  const r1 = await api('/shares/request', { method: 'POST', cookie: cookieB, body: { ownerUsername: 'user_val_a' } });
  assert.strictEqual(r1.status, 201);
  const { id } = await r1.json();

  // Duplikat pending -> 409
  const r2 = await api('/shares/request', { method: 'POST', cookie: cookieB, body: { ownerUsername: 'user_val_a' } });
  assert.strictEqual(r2.status, 409);

  // Pemilik menolak -> status rejected
  const rej = await api(`/shares/${id}/reject`, { method: 'POST', cookie: cookieA });
  assert.strictEqual(rej.status, 200);
  assert.strictEqual((await rej.json()).status, 'rejected');
});
