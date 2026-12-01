// Frontend FisioVault: memanggil API yang sudah ada (/auth, /files).
// Semua data dari server ditampilkan lewat textContent (bukan innerHTML)
// supaya nama file buatan pengguna tidak bisa menyisipkan script (XSS).
const $ = (sel) => document.querySelector(sel);

const authView = $('#auth-view');
const appView = $('#app-view');
let authMode = 'login';
let myFiles = [];

async function api(path, options = {}) {
  const res = await fetch(path, { credentials: 'same-origin', ...options });
  if (res.status === 204) return null;
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(body.error || 'Terjadi kesalahan'), { status: res.status });
  return body;
}

function postJson(path, data) {
  return api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) });
}

function setMsg(el, text, type) {
  el.textContent = text;
  el.className = `msg ${type || ''}`;
}

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
}

function iconFor(file) {
  if (file.kind === 'form') return '🪪';
  if (file.mime.startsWith('image/')) return '🖼️';
  if (file.mime.startsWith('video/')) return '🎬';
  if (file.mime === 'application/pdf') return '📄';
  return '📃';
}

// ---------- Login / daftar ----------
function showAuth() {
  appView.hidden = true;
  authView.hidden = false;
}

async function showApp(username) {
  authView.hidden = true;
  appView.hidden = false;
  $('#username').textContent = username;
  await loadFiles();
  await loadShares();
}

document.querySelectorAll('.tab').forEach((tab) => {
  tab.addEventListener('click', () => {
    authMode = tab.dataset.mode;
    document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t === tab));
    const isRegister = authMode === 'register';
    $('#auth-submit').textContent = isRegister ? 'Buat akun' : 'Masuk';
    $('#auth-hint').hidden = !isRegister;
    $('#auth-form [name=password]').autocomplete = isRegister ? 'new-password' : 'current-password';
    setMsg($('#auth-msg'), '');
  });
});

$('#auth-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.target;
  const msg = $('#auth-msg');
  const data = { username: form.username.value.trim(), password: form.password.value };
  const button = $('#auth-submit');
  button.disabled = true;
  try {
    if (authMode === 'register') await postJson('/auth/register', data);
    const user = await postJson('/auth/login', data);
    form.reset();
    setMsg(msg, '');
    await showApp(user.username);
  } catch (err) {
    setMsg(msg, err.message, 'error');
  } finally {
    button.disabled = false;
  }
});

$('#logout').addEventListener('click', async () => {
  await api('/auth/logout', { method: 'POST' }).catch(() => {});
  showAuth();
});

// ---------- Panel unggah & data pribadi ----------
document.querySelectorAll('.action').forEach((btn) => {
  btn.addEventListener('click', () => {
    const panel = document.getElementById(btn.dataset.panel);
    const open = panel.hidden;
    document.querySelectorAll('.panel').forEach((p) => (p.hidden = true));
    document.querySelectorAll('.action').forEach((b) => b.classList.remove('active'));
    panel.hidden = !open;
    btn.classList.toggle('active', open);
  });
});

// Pakai XHR (bukan fetch) supaya progres unggah video besar bisa ditampilkan.
$('#upload-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const form = e.target;
  const msg = form.querySelector('.msg');
  const progress = form.querySelector('.progress');
  const bar = form.querySelector('.bar');
  const button = form.querySelector('button');

  const xhr = new XMLHttpRequest();
  xhr.open('POST', '/files');
  xhr.upload.onprogress = (ev) => {
    if (ev.lengthComputable) bar.style.width = `${(ev.loaded / ev.total) * 100}%`;
  };
  xhr.onloadend = async () => {
    button.disabled = false;
    progress.hidden = true;
    const body = (() => { try { return JSON.parse(xhr.responseText); } catch { return {}; } })();
    if (xhr.status === 201) {
      setMsg(msg, `"${body.name}" tersimpan terenkripsi.`, 'ok');
      form.reset();
      await loadFiles();
    } else if (xhr.status === 401) {
      showAuth();
    } else {
      setMsg(msg, body.error || 'Unggah gagal', 'error');
    }
  };

  bar.style.width = '0';
  progress.hidden = false;
  button.disabled = true;
  setMsg(msg, 'Mengunggah & mengenkripsi...');
  xhr.send(new FormData(form));
});

$('#profile-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.target;
  const msg = form.querySelector('.msg');
  const data = Object.fromEntries(new FormData(form));
  try {
    await postJson('/files/form', data);
    setMsg(msg, 'Data pribadi tersimpan terenkripsi.', 'ok');
    form.reset();
    await loadFiles();
  } catch (err) {
    setMsg(msg, err.message, 'error');
  }
});

// ---------- Daftar dokumen ----------
async function loadFiles() {
  let files;
  try {
    files = await api('/files');
  } catch (err) {
    if (err.status === 401) return showAuth();
    throw err;
  }
  myFiles = files;

  const list = $('#file-list');
  list.replaceChildren();
  $('#empty').hidden = files.length > 0;

  const template = $('#file-item');
  for (const file of files) {
    const item = template.content.cloneNode(true);
    item.querySelector('.file-icon').textContent = iconFor(file);
    item.querySelector('.file-name').textContent = file.kind === 'form' ? 'Data pribadi' : file.name;
    item.querySelector('.file-meta').textContent =
      `${formatSize(file.size)} · ${new Date(file.createdAt).toLocaleString('id-ID')}`;

    const download = item.querySelector('.download');
    download.href = `/files/${encodeURIComponent(file.id)}/download?algo=${$('#algo').value}`;
    download.addEventListener('click', () => {
      download.href = `/files/${encodeURIComponent(file.id)}/download?algo=${$('#algo').value}`;
    });

    if (file.mime === 'application/pdf') {
      const signBtn = el('button', {
        type: 'button',
        className: 'btn ghost small',
        text: 'Tandatangani',
        onClick: () => openSignPdfBox(file),
      });
      const verifyBtn = el('button', {
        type: 'button',
        className: 'btn ghost small',
        text: 'Verifikasi',
        onClick: async () => {
          const res = await api(`/signatures/files/${encodeURIComponent(file.id)}/verify`);
          renderSigResult($('#file-verify-result'), file.name, res);
        },
      });
      download.before(signBtn, verifyBtn);
    }

    item.querySelector('.delete').addEventListener('click', async () => {
      if (!confirm(`Hapus "${file.kind === 'form' ? 'Data pribadi' : file.name}"? Tindakan ini tidak bisa dibatalkan.`)) return;
      await api(`/files/${encodeURIComponent(file.id)}`, { method: 'DELETE' });
      await loadFiles();
    });

    list.append(item);
  }
}

// ---------- Berbagi data terenkripsi (Tugas 2) ----------
function shortFp(fp) {
  if (!fp) return '-';
  return fp.slice(0, 16).toUpperCase().match(/.{1,4}/g).join('-');
}

function statusInfo(share) {
  if (share.expired) return { cls: 'expired', label: 'Kedaluwarsa' };
  const map = {
    pending: { cls: 'pending', label: 'Menunggu persetujuan' },
    approved: { cls: 'approved', label: 'Menunggu klaim kunci' },
    active: { cls: 'active', label: 'Aktif' },
    rejected: { cls: 'rejected', label: 'Ditolak' },
    revoked: { cls: 'revoked', label: 'Dicabut' },
  };
  return map[share.status] || { cls: '', label: share.status };
}

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'className') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
    else node.setAttribute(k, v);
  }
  for (const child of children) {
    if (child !== null && child !== undefined) node.append(child);
  }
  return node;
}

$('#share-request-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.target;
  const msg = form.querySelector('.msg');
  try {
    await postJson('/shares/request', {
      ownerUsername: form.ownerUsername.value.trim(),
      note: form.note.value.trim(),
    });
    setMsg(msg, 'Permintaan akses terkirim. Menunggu persetujuan pemilik data.', 'ok');
    form.reset();
    await loadShares();
  } catch (err) {
    setMsg(msg, err.message, 'error');
  }
});

$('#refresh-shares').addEventListener('click', () => loadShares());

$('#copy-key-package').addEventListener('click', async () => {
  const text = $('#key-package-text').value;
  try {
    await navigator.clipboard.writeText(text);
    setMsg($('#copy-key-msg'), 'Tersalin! Kirim lewat WhatsApp atau Email.', 'ok');
  } catch {
    $('#key-package-text').select();
    setMsg($('#copy-key-msg'), 'Pilih & salin teks secara manual (Ctrl/Cmd+C).', 'ok');
  }
});

$('#close-key-package').addEventListener('click', () => {
  $('#key-package-box').hidden = true;
  $('#key-package-text').value = '';
  setMsg($('#copy-key-msg'), '');
});

$('#close-shared-viewer').addEventListener('click', () => {
  $('#shared-viewer').hidden = true;
  $('#shared-preview').hidden = true;
  $('#shared-preview').replaceChildren();
});

async function loadShares() {
  let keyInfo, incoming, outgoing;
  try {
    [keyInfo, incoming, outgoing] = await Promise.all([
      api('/shares/my-key'),
      api('/shares/incoming'),
      api('/shares/outgoing'),
    ]);
  } catch (err) {
    if (err.status === 401) return showAuth();
    throw err;
  }

  $('#my-fingerprint').textContent = shortFp(keyInfo.publicKeyFingerprint);
  renderIncomingShares(incoming);
  renderOutgoingShares(outgoing);
}

function renderIncomingShares(items) {
  const list = $('#incoming-shares');
  list.replaceChildren();
  $('#incoming-empty').hidden = items.length > 0;

  for (const s of items) {
    const st = statusInfo(s);
    const li = el(
      'li',
      { className: 'share-item' },
      el(
        'div',
        { className: 'share-head' },
        el('strong', { text: `Dari: ${s.requesterUsername}` }),
        el('span', { className: `badge ${st.cls}`, text: st.label })
      ),
      el('small', {
        className: 'muted',
        text: `Sidik jari kunci peminta: ${shortFp(s.counterpartyFingerprint)}`,
      })
    );

    if (s.note) {
      li.append(el('small', { text: `Catatan: ${s.note}` }));
    }

    if (s.status === 'pending') {
      const msg = el('p', { className: 'msg' });
      const checks = el('div', { className: 'check-list' });
      if (myFiles.length === 0) {
        checks.append(el('small', { className: 'muted', text: 'Belum ada dokumen untuk dibagikan.' }));
      } else {
        for (const f of myFiles) {
          const cb = el('input', { type: 'checkbox', value: f.id });
          checks.append(
            el('label', { className: 'check-row' }, cb, document.createTextNode(f.kind === 'form' ? 'Data pribadi' : f.name))
          );
        }
      }

      const daysInput = el('input', { type: 'number', min: '1', max: '90', value: '7', className: 'days-input' });
      const approveBtn = el('button', {
        type: 'button',
        className: 'btn primary small',
        text: 'Setujui & buat kunci',
        onClick: async () => {
          const fileIds = [...checks.querySelectorAll('input:checked')].map((c) => c.value);
          if (fileIds.length === 0) {
            return setMsg(msg, 'Pilih minimal 1 dokumen terlebih dahulu.', 'error');
          }
          approveBtn.disabled = true;
          try {
            const res = await postJson(`/shares/${encodeURIComponent(s.id)}/approve`, {
              fileIds,
              expiresInDays: Number(daysInput.value) || 7,
            });
            $('#key-package-info').textContent =
              `Kirim paket kunci ini ke "${res.requesterUsername}" lewat WhatsApp/Email (sidik jari: ${shortFp(res.requesterFingerprint)}). Paket hanya ditampilkan sekali.`;
            $('#key-package-text').value = res.encryptedKeyPackage;
            setMsg($('#copy-key-msg'), '');
            $('#key-package-box').hidden = false;
            $('#key-package-box').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
            await loadShares();
          } catch (err) {
            setMsg(msg, err.message, 'error');
            approveBtn.disabled = false;
          }
        },
      });

      const rejectBtn = el('button', {
        type: 'button',
        className: 'btn danger small',
        text: 'Tolak',
        onClick: async () => {
          await postJson(`/shares/${encodeURIComponent(s.id)}/reject`, {});
          await loadShares();
        },
      });

      li.append(
        checks,
        el('div', { className: 'row-actions' }, el('small', { text: 'Berlaku (hari):' }), daysInput, approveBtn, rejectBtn),
        msg
      );
    } else if (s.status === 'approved' || s.status === 'active') {
      const expText = s.expiresAt ? new Date(s.expiresAt).toLocaleString('id-ID') : '-';
      li.append(
        el('small', { className: 'muted', text: `${s.fileCount} dokumen · berlaku sampai ${expText}` }),
        el(
          'div',
          { className: 'row-actions' },
          el('button', {
            type: 'button',
            className: 'btn danger small',
            text: 'Cabut akses',
            onClick: async () => {
              if (!confirm(`Cabut akses berbagi untuk "${s.requesterUsername}"?`)) return;
              await postJson(`/shares/${encodeURIComponent(s.id)}/revoke`, {});
              await loadShares();
            },
          })
        )
      );
    }

    list.append(li);
  }
}

function renderOutgoingShares(items) {
  const list = $('#outgoing-shares');
  list.replaceChildren();
  $('#outgoing-empty').hidden = items.length > 0;

  for (const s of items) {
    const st = statusInfo(s);
    const li = el(
      'li',
      { className: 'share-item' },
      el(
        'div',
        { className: 'share-head' },
        el('strong', { text: `Pemilik: ${s.ownerUsername}` }),
        el('span', { className: `badge ${st.cls}`, text: st.label })
      )
    );

    if (s.note) li.append(el('small', { className: 'muted', text: `Catatan: ${s.note}` }));

    if (s.status === 'approved' && !s.expired) {
      const pkgInput = el('textarea', {
        rows: '3',
        placeholder: 'Tempel paket kunci FISIOVAULT-KEY-V1:... dari WhatsApp/Email',
      });
      const passInput = el('input', {
        type: 'password',
        placeholder: 'Masukkan password akun Anda untuk membuka kunci privat',
        autocomplete: 'current-password',
      });
      const msg = el('p', { className: 'msg' });
      const claimBtn = el('button', {
        type: 'button',
        className: 'btn primary small',
        text: 'Dekripsi & simpan kunci',
        onClick: async () => {
          claimBtn.disabled = true;
          try {
            await postJson(`/shares/${encodeURIComponent(s.id)}/claim`, {
              encryptedKeyPackage: pkgInput.value.trim(),
              password: passInput.value,
            });
            await loadShares();
          } catch (err) {
            setMsg(msg, err.message, 'error');
            claimBtn.disabled = false;
          }
        },
      });
      li.append(pkgInput, passInput, el('div', { className: 'row-actions' }, claimBtn), msg);
    } else if (s.status === 'active' && !s.expired) {
      const expText = s.expiresAt ? new Date(s.expiresAt).toLocaleString('id-ID') : '-';
      li.append(
        el('small', { className: 'muted', text: `${s.fileCount} dokumen · berlaku sampai ${expText}` }),
        el(
          'div',
          { className: 'row-actions' },
          el('button', {
            type: 'button',
            className: 'btn primary small',
            text: 'Lihat dokumen bersama',
            onClick: () => openSharedViewer(s.id),
          })
        )
      );
    }

    list.append(li);
  }
}

async function openSharedViewer(shareId) {
  const viewer = $('#shared-viewer');
  const list = $('#shared-file-list');
  const preview = $('#shared-preview');
  preview.hidden = true;
  preview.replaceChildren();

  const data = await api(`/shares/${encodeURIComponent(shareId)}/files`);
  $('#shared-viewer-title').textContent = `Dokumen Bersama dari ${data.ownerUsername}`;
  $('#shared-viewer-meta').textContent =
    `${data.files.length} dokumen · berlaku sampai ${new Date(data.expiresAt).toLocaleString('id-ID')}`;

  list.replaceChildren();
  for (const file of data.files) {
    const li = el(
      'li',
      { className: 'file' },
      el('span', { className: 'file-icon', text: iconFor(file) }),
      el(
        'div',
        { className: 'file-info' },
        el('strong', { className: 'file-name', text: file.kind === 'form' ? 'Data pribadi' : file.name }),
        el('small', {
          className: 'muted file-meta',
          text: `${formatSize(file.size)} · ${new Date(file.createdAt).toLocaleString('id-ID')}`,
        })
      )
    );

    const baseDl = `/shares/${encodeURIComponent(shareId)}/files/${encodeURIComponent(file.id)}/download`;

    if (file.mime.startsWith('image/') || file.kind === 'form') {
      li.append(
        el('button', {
          type: 'button',
          className: 'btn ghost small',
          text: 'Pratinjau',
          onClick: async () => {
            preview.replaceChildren();
            preview.hidden = false;
            if (file.mime.startsWith('image/')) {
              preview.append(el('img', { src: `${baseDl}?inline=1`, alt: file.name }));
            } else {
              const json = await api(`${baseDl}?inline=1`);
              preview.append(el('pre', { text: JSON.stringify(json, null, 2) }));
            }
          },
        })
      );
    }

    if (file.mime === 'application/pdf') {
      li.append(
        el('button', {
          type: 'button',
          className: 'btn ghost small',
          text: 'Verifikasi TTD',
          onClick: async () => {
            const res = await api(
              `/signatures/shares/${encodeURIComponent(shareId)}/files/${encodeURIComponent(file.id)}/verify`
            );
            preview.replaceChildren();
            preview.hidden = false;
            const box = el('div', { className: 'sig-result' });
            renderSigResult(box, file.name, res);
            preview.append(box);
          },
        })
      );
    }

    li.append(el('a', { className: 'btn small download', href: baseDl, text: 'Unduh' }));
    list.append(li);
  }

  viewer.hidden = false;
  viewer.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

// ---------- Tanda tangan & verifikasi digital PDF (Tugas 3) ----------
function renderSigResult(container, docName, r) {
  container.replaceChildren();
  container.hidden = false;
  container.className = `sig-result ${r.valid ? 'valid' : 'invalid'}`;

  let headline;
  if (!r.signed) headline = `Belum ditandatangani — ${docName}`;
  else if (r.valid) headline = `Tanda tangan VALID — ${docName}`;
  else headline = `Tanda tangan TIDAK VALID — ${docName}`;

  container.append(el('strong', { text: headline }));
  container.append(el('span', { text: r.reasonMessage || '' }));

  if (r.signed) {
    const accountText = r.registeredSigner
      ? r.identityMatchesAccount
        ? `Akun FisioVault terverifikasi: ${r.registeredSigner}`
        : `Kunci terdaftar milik ${r.registeredSigner}, tetapi nama di sertifikat (${r.subjectCN}) berbeda`
      : 'Kunci publik tidak terdaftar di FisioVault (penandatangan eksternal / tidak dikenal)';

    container.append(
      el('small', { text: `Penandatangan (CN): ${r.subjectCN || r.signerName || '-'} · ${accountText}` }),
      el('small', {
        className: 'muted',
        text: `Waktu tanda tangan: ${r.signingTime ? new Date(r.signingTime).toLocaleString('id-ID') : '-'} · Sidik jari: ${shortFp(r.publicKeyFingerprint)}`,
      })
    );
    if (r.reason) container.append(el('small', { className: 'muted', text: `Alasan: ${r.reason}` }));
  }
}

function openSignPdfBox(file) {
  const box = $('#sign-pdf-box');
  const form = $('#sign-pdf-form');
  $('#sign-pdf-title').textContent = `Tandatangani "${file.name}"`;
  form.fileId.value = file.id;
  form.password.value = '';
  setMsg(form.querySelector('.msg'), '');
  box.hidden = false;
  box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

$('#cancel-sign-pdf').addEventListener('click', () => {
  $('#sign-pdf-box').hidden = true;
  $('#sign-pdf-form').reset();
});

$('#sign-pdf-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.target;
  const msg = form.querySelector('.msg');
  const btn = form.querySelector('button[type=submit]');
  btn.disabled = true;
  try {
    const res = await postJson(`/signatures/files/${encodeURIComponent(form.fileId.value)}/sign`, {
      reason: form.reason.value.trim(),
      password: form.password.value,
    });
    $('#sign-pdf-box').hidden = true;
    form.reset();
    await loadFiles();
    renderSigResult($('#file-verify-result'), res.file.name, res.verification);
  } catch (err) {
    setMsg(msg, err.message, 'error');
  } finally {
    btn.disabled = false;
  }
});

$('#verify-upload-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.target;
  const msg = form.querySelector('.msg');
  const file = form.file.files[0];
  if (!file) return;
  setMsg(msg, 'Memverifikasi tanda tangan PDF...');
  try {
    const fd = new FormData();
    fd.append('file', file);
    const res = await api('/signatures/verify-upload', { method: 'POST', body: fd });
    setMsg(msg, '');
    renderSigResult($('#verify-upload-result'), file.name, res);
  } catch (err) {
    setMsg(msg, err.message, 'error');
    $('#verify-upload-result').hidden = true;
  }
});

// ---------- Mulai ----------
api('/auth/me')
  .then((user) => showApp(user.username))
  .catch(() => showAuth());
