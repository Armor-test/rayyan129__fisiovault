const path = require('path');
const express = require('express');

const sharing = require('../services/sharing');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();
router.use(requireAuth);

const SAFE_INLINE_MIMES = new Set(['image/jpeg', 'image/png', 'application/json']);

router.get('/my-key', (req, res) => {
  res.json(sharing.getMyKeyInfo(req.user.id));
});

router.post('/request', (req, res) => {
  const created = sharing.createShareRequest(req.user.id, req.body || {});
  res.status(201).json(created);
});

router.get('/incoming', (req, res) => {
  res.json(sharing.listIncoming(req.user.id));
});

router.get('/outgoing', (req, res) => {
  res.json(sharing.listOutgoing(req.user.id));
});

router.post('/:id/approve', (req, res) => {
  const result = sharing.approveShare(req.user.id, req.params.id, req.body || {});
  res.json(result);
});

router.post('/:id/reject', (req, res) => {
  const result = sharing.rejectShare(req.user.id, req.params.id);
  res.json(result);
});

router.post('/:id/claim', async (req, res) => {
  const result = await sharing.claimShareKey(req.user.id, req.params.id, req.body || {});
  res.json(result);
});

router.post('/:id/revoke', (req, res) => {
  const result = sharing.revokeShare(req.user.id, req.params.id);
  res.json(result);
});

router.get('/:id/files', (req, res) => {
  res.json(sharing.listSharedFiles(req.user.id, req.params.id));
});

router.get('/:id/files/:fileId/download', async (req, res) => {
  const access = sharing.prepareSharedDownload(req.user.id, req.params.id, req.params.fileId);
  const inline = req.query.inline === '1' && SAFE_INLINE_MIMES.has(access.mime);
  const disposition = inline ? 'inline' : 'attachment';

  res.set({
    'Content-Type': access.mime,
    'Content-Length': access.size,
    'Content-Disposition': `${disposition}; filename="shared${path.extname(access.name)}"; filename*=UTF-8''${encodeURIComponent(access.name)}`,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });

  try {
    await access.decryptTo(res);
  } catch (err) {
    console.error(`Dekripsi file bersama gagal (share ${req.params.id}, file ${access.fileId}): ${err.message}`);
    res.destroy();
  }
});

module.exports = router;
