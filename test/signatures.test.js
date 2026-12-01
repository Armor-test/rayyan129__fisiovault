const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { PDFDocument, StandardFonts } = require('pdf-lib');

const tmpStorage = fs.mkdtempSync(path.join(os.tmpdir(), 'fisiovault-sigs-'));
process.env.DB_PATH = ':memory:';
process.env.STORAGE_DIR = tmpStorage;
process.env.FISIOVAULT_MASTER_KEY = crypto.randomBytes(32).toString('hex');

const test = require('node:test');
const assert = require('node:assert');

const app = require('../src/app');
const db = require('../src/db');
const asym = require('../src/crypto/asymmetric');
const x509 = require('../src/crypto/x509');
const pdfsig = require('../src/crypto/pdfsig');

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

async function makeSamplePdf(text) {
  const doc = await PDFDocument.create();
  const page = doc.addPage([400, 300]);
  const font = await doc.embedFont(StandardFonts.Helvetica);
  page.drawText(text, { x: 40, y: 240, size: 12, font });
  return Buffer.from(await doc.save());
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

test('alur lengkap tanda tangan PDF: sign -> verify internal -> unduh & verify eksternal -> deteksi tampering', async () => {
  const pass = 'pasien-pass-999';
  const cookie = await registerAndLogin('pasien_ttd', pass);
  const pdfBytes = await makeSamplePdf('Surat Rujukan Fisioterapi RS A ke Klinik B');
  const uploaded = await uploadBuffer(cookie, 'rujukan.pdf', pdfBytes);
  const pngFile = await uploadBuffer(cookie, 'foto.png', crypto.randomBytes(512));

  // Non-PDF ditolak 400; password salah ditolak 401
  assert.strictEqual(
    (await api(`/signatures/files/${pngFile.id}/sign`, { method: 'POST', cookie, body: { password: pass } })).status,
    400
  );
  assert.strictEqual(
    (await api(`/signatures/files/${uploaded.id}/sign`, { method: 'POST', cookie, body: { password: 'salah' } })).status,
    401
  );

  // PDF asli belum bertanda tangan
  const before = await (await api(`/signatures/files/${uploaded.id}/verify`, { cookie })).json();
  assert.strictEqual(before.signed, false);

  // Tandatangani PDF
  const signRes = await api(`/signatures/files/${uploaded.id}/sign`, {
    method: 'POST',
    cookie,
    body: { password: pass, reason: 'Pengesahan rujukan pasien' },
  });
  assert.strictEqual(signRes.status, 201);
  const signedData = await signRes.json();
  assert.strictEqual(signedData.file.name, 'rujukan-signed.pdf');
  assert.strictEqual(signedData.verification.valid, true);
  assert.strictEqual(signedData.verification.registeredSigner, 'pasien_ttd');
  assert.strictEqual(signedData.verification.identityMatchesAccount, true);

  // Verifikasi ulang PDF bertanda tangan yang tersimpan di vault
  const verifyStored = await (await api(`/signatures/files/${signedData.file.id}/verify`, { cookie })).json();
  assert.strictEqual(verifyStored.valid, true);
  assert.strictEqual(verifyStored.registeredSigner, 'pasien_ttd');

  // Unduh PDF bertanda tangan dan verifikasi via upload eksternal
  const dlRes = await api(`/files/${signedData.file.id}/download?algo=aes`, { cookie });
  assert.strictEqual(dlRes.status, 200);
  const downloadedPdf = Buffer.from(await dlRes.arrayBuffer());

  const formOk = new FormData();
  formOk.append('file', new Blob([downloadedPdf]), 'rujukan-signed.pdf');
  const extOk = await (await fetch(`${base}/signatures/verify-upload`, { method: 'POST', headers: { Cookie: cookie }, body: formOk })).json();
  assert.strictEqual(extOk.valid, true);
  assert.strictEqual(extOk.registeredSigner, 'pasien_ttd');

  // Ubah 1 byte isi PDF -> verifikasi eksternal menolak
  const tampered = Buffer.from(downloadedPdf);
  tampered[25] ^= 0x01;
  const formBad = new FormData();
  formBad.append('file', new Blob([tampered]), 'rujukan-tampered.pdf');
  const extBad = await (await fetch(`${base}/signatures/verify-upload`, { method: 'POST', headers: { Cookie: cookie }, body: formBad })).json();
  assert.strictEqual(extBad.signed, true);
  assert.strictEqual(extBad.valid, false);
  assert.strictEqual(extBad.digestMatches, false);
});

test('integrasi Tugas 2 + 3: penerima data bersama dapat memverifikasi tanda tangan PDF milik pasien', async () => {
  const passA = 'owner-pass-123';
  const passB = 'fisio-pass-456';
  const cookieA = await registerAndLogin('pasien_share_sig', passA);
  const cookieB = await registerAndLogin('fisio_share_sig', passB);

  const pdf = await uploadBuffer(cookieA, 'hasil-rontgen.pdf', await makeSamplePdf('Hasil Rontgen Lutut'));
  const signed = await (
    await api(`/signatures/files/${pdf.id}/sign`, {
      method: 'POST',
      cookie: cookieA,
      body: { password: passA, reason: 'Dokumen asli pasien' },
    })
  ).json();

  // Bagikan PDF bertanda tangan ke fisioterapis (alur Tugas 2)
  const req = await (
    await api('/shares/request', {
      method: 'POST',
      cookie: cookieB,
      body: { ownerUsername: 'pasien_share_sig' },
    })
  ).json();
  const approved = await (
    await api(`/shares/${req.id}/approve`, {
      method: 'POST',
      cookie: cookieA,
      body: { fileIds: [signed.file.id] },
    })
  ).json();
  await api(`/shares/${req.id}/claim`, {
    method: 'POST',
    cookie: cookieB,
    body: { encryptedKeyPackage: approved.encryptedKeyPackage, password: passB },
  });

  // Fisioterapis memverifikasi tanda tangan PDF bersama
  const verRes = await api(`/signatures/shares/${req.id}/files/${signed.file.id}/verify`, { cookie: cookieB });
  assert.strictEqual(verRes.status, 200);
  const ver = await verRes.json();
  assert.strictEqual(ver.valid, true);
  assert.strictEqual(ver.registeredSigner, 'pasien_share_sig');
  assert.strictEqual(ver.identityMatchesAccount, true);
});

test('akun tanpa pasangan kunci otomatis dibangkitkan saat generate key / menandatangani', async () => {
  const pass = 'legacy-pass-123';
  const cookie = await registerAndLogin('user_legacy_nokey', pass);

  // Simulasikan akun lama yang belum punya keypair maupun sertifikat
  db.prepare(
    'UPDATE users SET public_key = NULL, public_key_fingerprint = NULL, private_key_enc = NULL, kek_salt = NULL, signing_cert = NULL WHERE username = ?'
  ).run('user_legacy_nokey');

  const certBefore = await (await api('/signatures/certificate', { cookie })).json();
  assert.strictEqual(certBefore.hasKeyPair, false);

  const genRes = await api('/signatures/keys/generate', { method: 'POST', cookie, body: { password: pass } });
  assert.strictEqual(genRes.status, 200);
  const gen = await genRes.json();
  assert.strictEqual(gen.generatedKeyPair, true);
  assert.strictEqual(gen.generatedCert, true);
  assert.match(gen.publicKeyFingerprint, /^[0-9a-f]{64}$/);

  // Unduh sertifikat .crt
  const dlCert = await api('/signatures/certificate/download', { cookie });
  assert.strictEqual(dlCert.status, 200);
  assert.ok((await dlCert.text()).includes('BEGIN CERTIFICATE'));
});

test('sertifikat palsu yang mengklaim nama pengguna lain terdeteksi tidak cocok akun terdaftar', async () => {
  const cookie = await registerAndLogin('korban_spoof', 'pass-aman-123');
  const attackerKp = await asym.generateUserKeyPair();
  const fakeCert = x509.createSelfSignedCert({
    publicKeyPem: attackerKp.publicKey,
    privateKeyPem: attackerKp.privateKey,
    commonName: 'korban_spoof', // memalsukan CN
  });
  const forgedPdf = await pdfsig.signPdf(await makeSamplePdf('Rujukan palsu'), {
    privateKeyPem: attackerKp.privateKey,
    certDer: fakeCert.der,
    signerName: 'korban_spoof',
  });

  const form = new FormData();
  form.append('file', new Blob([forgedPdf]), 'palsu.pdf');
  const res = await (await fetch(`${base}/signatures/verify-upload`, { method: 'POST', headers: { Cookie: cookie }, body: form })).json();
  assert.strictEqual(res.signed, true);
  assert.strictEqual(res.registeredSigner, null);
  assert.strictEqual(res.identityMatchesAccount, false);
});
