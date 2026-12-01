const express = require('express');
const busboy = require('busboy');

const signatures = require('../services/signatures');
const { requireAuth, requireFileOwner } = require('../middleware/auth');

const router = express.Router();
router.use(requireAuth);

function httpError(status, message) {
  return Object.assign(new Error(message), { status });
}

function receivePdfBuffer(req, maxBytes) {
  return new Promise((resolve, reject) => {
    let bb;
    try {
      bb = busboy({ headers: req.headers, limits: { files: 1, fileSize: maxBytes } });
    } catch {
      return reject(httpError(400, 'Request harus multipart/form-data'));
    }
    let received = false;
    bb.on('file', (field, stream) => {
      if (field !== 'file' || received) return stream.resume();
      received = true;
      const chunks = [];
      stream.on('data', (c) => chunks.push(c));
      stream.on('end', () => {
        if (stream.truncated) {
          return reject(httpError(413, 'Ukuran PDF melebihi batas 50 MB'));
        }
        resolve(Buffer.concat(chunks));
      });
      stream.on('error', reject);
    });
    bb.on('error', reject);
    bb.on('close', () => {
      if (!received) reject(httpError(400, 'Field "file" wajib ada'));
    });
    req.pipe(bb);
  });
}

router.get('/certificate', (req, res) => {
  res.json(signatures.getSigningCertificate(req.user.id));
});

router.get('/certificate/download', (req, res) => {
  const info = signatures.getSigningCertificate(req.user.id);
  if (!info.certificatePem) {
    return res.status(404).json({ error: 'Sertifikat belum tersedia; bangkitkan kunci terlebih dahulu' });
  }
  res.set({
    'Content-Type': 'application/x-pem-file',
    'Content-Disposition': `attachment; filename="fisiovault-${info.username}.crt"`,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  res.send(info.certificatePem);
});

// Membangkitkan pasangan kunci RSA + sertifikat X.509 jika akun belum memilikinya.
router.post('/keys/generate', async (req, res) => {
  const { password } = req.body || {};
  const id = await signatures.ensureSigningIdentity(req.user.id, password);
  res.json({
    username: id.username,
    publicKeyFingerprint: id.fingerprint,
    generatedKeyPair: id.generatedKeyPair,
    generatedCert: id.generatedCert,
  });
});

router.post('/files/:id/sign', requireFileOwner, async (req, res) => {
  const result = await signatures.signStoredPdf(req.user.id, req.file, req.body || {});
  res.status(201).json(result);
});

router.get('/files/:id/verify', requireFileOwner, async (req, res) => {
  const result = await signatures.verifyStoredPdf(req.file);
  res.json(result);
});

router.get('/shares/:shareId/files/:fileId/verify', async (req, res) => {
  const result = await signatures.verifySharedPdf(req.user.id, req.params.shareId, req.params.fileId);
  res.json(result);
});

router.post('/verify-upload', async (req, res) => {
  const buf = await receivePdfBuffer(req, signatures.MAX_SIGN_PDF_BYTES);
  const result = signatures.verifyUploadedPdfBuffer(buf);
  res.json(result);
});

module.exports = router;
