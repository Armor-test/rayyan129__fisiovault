const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { PDFDocument, StandardFonts } = require('pdf-lib');

const asym = require('../../src/crypto/asymmetric');
const x509 = require('../../src/crypto/x509');
const pdfsig = require('../../src/crypto/pdfsig');

async function makeSamplePdf(text = 'Surat Rujukan Fisioterapi — Pasien Budi') {
  const doc = await PDFDocument.create();
  const page = doc.addPage([400, 300]);
  const font = await doc.embedFont(StandardFonts.Helvetica);
  page.drawText(text, { x: 40, y: 240, size: 12, font });
  return Buffer.from(await doc.save());
}

test('signPdf & verifyPdfSignature round-trip: tanda tangan valid dan sertifikat cocok', async () => {
  const kp = await asym.generateUserKeyPair();
  const cert = x509.createSelfSignedCert({
    publicKeyPem: kp.publicKey,
    privateKeyPem: kp.privateKey,
    commonName: 'pasien_budi',
  });
  const pdf = await makeSamplePdf();

  const signed = await pdfsig.signPdf(pdf, {
    privateKeyPem: kp.privateKey,
    certDer: cert.der,
    signerName: 'pasien_budi',
    reason: 'Pengesahan surat rujukan fisioterapi',
  });

  const result = pdfsig.verifyPdfSignature(signed);
  assert.strictEqual(result.signed, true);
  assert.strictEqual(result.valid, true);
  assert.strictEqual(result.wholeFileCovered, true);
  assert.strictEqual(result.digestMatches, true);
  assert.strictEqual(result.signatureValid, true);
  assert.strictEqual(result.certValid, true);
  assert.strictEqual(result.subjectCN, 'pasien_budi');
  assert.strictEqual(result.publicKeyFingerprint, kp.fingerprint);
});

test('PDF tanpa tanda tangan dilaporkan signed=false', async () => {
  const pdf = await makeSamplePdf();
  const result = pdfsig.verifyPdfSignature(pdf);
  assert.strictEqual(result.signed, false);
  assert.strictEqual(result.valid, false);
});

test('modifikasi 1 byte isi PDF setelah ditandatangani -> integritas gagal', async () => {
  const kp = await asym.generateUserKeyPair();
  const cert = x509.createSelfSignedCert({
    publicKeyPem: kp.publicKey,
    privateKeyPem: kp.privateKey,
    commonName: 'pasien_budi',
  });
  const signed = await pdfsig.signPdf(await makeSamplePdf(), {
    privateKeyPem: kp.privateKey,
    certDer: cert.der,
    signerName: 'pasien_budi',
  });

  // Ubah 1 byte di bagian awal PDF (sebelum /Contents)
  const tampered = Buffer.from(signed);
  tampered[20] ^= 0x01;

  const result = pdfsig.verifyPdfSignature(tampered);
  assert.strictEqual(result.signed, true);
  assert.strictEqual(result.valid, false);
  assert.strictEqual(result.digestMatches, false);
});

test('penambahan byte di akhir PDF di luar ByteRange (incremental tampering) -> ditolak', async () => {
  const kp = await asym.generateUserKeyPair();
  const cert = x509.createSelfSignedCert({
    publicKeyPem: kp.publicKey,
    privateKeyPem: kp.privateKey,
    commonName: 'pasien_budi',
  });
  const signed = await pdfsig.signPdf(await makeSamplePdf(), {
    privateKeyPem: kp.privateKey,
    certDer: cert.der,
    signerName: 'pasien_budi',
  });

  const appended = Buffer.concat([signed, Buffer.from('\n% injected comment\n')]);
  const result = pdfsig.verifyPdfSignature(appended);
  assert.strictEqual(result.signed, true);
  assert.strictEqual(result.valid, false);
  assert.strictEqual(result.wholeFileCovered, false);
});

test('verifikasi oleh pembaca PDF pihak ketiga (Poppler pdfsig) menyatakan Signature is Valid', async (t) => {
  let pdfsigBin;
  try {
    pdfsigBin = execFileSync('which', ['pdfsig']).toString().trim();
  } catch {
    t.skip('pdfsig tidak terpasang di environment ini');
    return;
  }

  const kp = await asym.generateUserKeyPair();
  const cert = x509.createSelfSignedCert({
    publicKeyPem: kp.publicKey,
    privateKeyPem: kp.privateKey,
    commonName: 'dr_fisio_sari',
  });
  const signed = await pdfsig.signPdf(await makeSamplePdf('Hasil Evaluasi Fisioterapi Lutut'), {
    privateKeyPem: kp.privateKey,
    certDer: cert.der,
    signerName: 'dr_fisio_sari',
    reason: 'Verifikasi klinis FisioVault',
  });

  const tmpFile = path.join(os.tmpdir(), `fisiovault-sig-${Date.now()}.pdf`);
  fs.writeFileSync(tmpFile, signed);
  try {
    const out = execFileSync(pdfsigBin, ['-nocert', tmpFile], { encoding: 'utf8' });
    assert.match(out, /Signature Validation:\s*Signature is Valid\./);
    assert.match(out, /CN=dr_fisio_sari/);
    assert.match(out, /adbe\.pkcs7\.detached/);
  } finally {
    fs.rmSync(tmpFile, { force: true });
  }
});
