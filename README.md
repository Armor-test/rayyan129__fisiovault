# FisioVault

Aplikasi web tempat pasien fisioterapi menyimpan sendiri dokumen terapinya
(data pribadi, scan KTP/BPJS, rujukan, rontgen, program latihan, video) secara
terenkripsi. Setiap dokumen dienkripsi dengan **AES-256-GCM, DES-CBC, dan RC4**
untuk dibandingkan kinerja dan keamanannya.

Tugas kelompok mata kuliah Keamanan Informasi, Institut Teknologi Sepuluh Nopember.

| Nama | NRP |
|---|---|
| Rayyan Muhtar Ali | 5054251051 |
| Muhammad Farid Wijdan | 5054251042 |

## Laporan

- **Tugas 1:** [Laporan (PDF)](docs/Laporan-FisioVault.pdf) · [Laporan (Word)](docs/Laporan-FisioVault.docx) · [Bahan laporan (Markdown)](docs/bahan-laporan.md)
- **Tugas 2 (Berbagi Data Terenkripsi):** [Laporan Tugas 2 (PDF)](docs/Laporan-Tugas-2-FisioVault.pdf) · [Laporan Tugas 2 (Markdown)](docs/Laporan-Tugas-2-FisioVault.md)
- **Tugas 3 (Tanda Tangan Digital PDF):** [Laporan Tugas 3 (PDF)](docs/Laporan-Tugas-3-FisioVault.pdf) · [Laporan Tugas 3 (Markdown)](docs/Laporan-Tugas-3-FisioVault.md)

## Riwayat percakapan dengan asisten AI

Proyek ini dikerjakan dengan bantuan asisten AI. Riwayat percakapannya:

- [Log percakapan Tugas 1 dengan Claude Code](docs/percakapan-claude-code.md) (transkrip pengerjaan Tugas 1)
- [Log percakapan Tugas 2 dengan Antigravity](docs/percakapan-tugas-2-antigravity.md) (transkrip pengerjaan Tugas 2)
- [Log percakapan Tugas 3 dengan Antigravity](docs/percakapan-tugas-3-antigravity.md) (transkrip pengerjaan Tugas 3)
- [Percakapan ChatGPT](https://chatgpt.com/share/6adf7731-ad74-83ec-a639-1f1e0ea17cc7?ogimg=plain)
- [Percakapan Claude (claude.ai)](https://claude.ai/share/b238a9c7-c48e-433f-8a2a-21ffb23a5d5a)

## Cara menjalankan

Butuh Node.js 22.9 atau lebih baru (disarankan v24 LTS).

```powershell
npm install
Copy-Item .env.example .env
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
# tempel hasilnya ke FISIOVAULT_MASTER_KEY di file .env
npm start
```

Buka http://localhost:3000.

| Perintah | Fungsi |
|---|---|
| `npm start` | Menjalankan aplikasi |
| `npm test` | Menjalankan 58 tes otomatis |
| `npm run bench` | Menjalankan benchmark (hasil di `bench/results/`) |

## Struktur

| Folder | Isi |
|---|---|
| `src/crypto/` | AES-256-GCM, DES-CBC, RC4, envelope encryption, RSA-2048 OAEP-SHA256, ASN.1 DER, X.509 v3, dan CMS PDF signature |
| `src/routes/`, `src/middleware/`, `src/auth/` | Registrasi/login, sesi, unggah/unduh, cek kepemilikan file, `/shares`, dan `/signatures` |
| `src/services/` | `vault.js` (enkripsi 3 algoritma), `sharing.js` (berbagi data), dan `signatures.js` (tanda tangan & verifikasi PDF) |
| `public/` | Antarmuka web |
| `test/` | Tes otomatis |
| `bench/` | Skrip dan hasil benchmark |
| `docs/` | Laporan dan log percakapan |
