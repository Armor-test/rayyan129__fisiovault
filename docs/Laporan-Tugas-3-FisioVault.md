---
geometry: "a4paper, top=1.25cm, bottom=1.25cm, left=1.4cm, right=1.4cm"
fontsize: 9pt
linestretch: 1.04
header-includes:
  - \usepackage{titlesec}
  - \titlespacing*{\section}{0pt}{6pt}{2.5pt}
  - \titleformat{\section}{\normalsize\bfseries}{}{0em}{}
  - \usepackage{booktabs}
  - \usepackage{array}
  - \setlength{\parskip}{3.5pt}
  - \setlength{\parindent}{0pt}
  - \renewcommand{\arraystretch}{1.12}
  - \pagestyle{plain}
---

\begin{center}
{\large\bfseries Laporan Tugas 3 — Tanda Tangan Digital Tertanam pada PDF FisioVault}\\[3pt]
{\small Mata Kuliah Keamanan Informasi · Institut Teknologi Sepuluh Nopember}\\[2pt]
{\small Rayyan Muhtar Ali (5054251051) · Muhammad Farid Wijdan (5054251042) · \texttt{github.com/rayyan129/fisiovault}}
\end{center}
\vspace{2pt}
\hrule
\vspace{4pt}

# 1. Mengapa Tanda Tangan Digital PDF Dibutuhkan pada FisioVault

Pada Tugas 1 dan Tugas 2, FisioVault telah melindungi **kerahasiaan** penyimpanan dokumen terapi pasien dan mekanisme berbagi data antar pengguna. Namun, begitu sebuah dokumen PDF—seperti **surat rujukan, hasil rontgen PDF, atau laporan evaluasi fisioterapi**—diunduh keluar dari aplikasi atau diteruskan ke faskes lain, enkripsi penyimpanan tidak lagi membuktikan **keaslian penerbit (*authenticity*)**, **keutuhan dokumen pasca-pengesahan (*integrity*)**, maupun **anti-penyangkalan (*non-repudiation*)**. Tanpa tanda tangan digital, dokumen rujukan PDF mudah dipalsukan atau diubah sebagian isinya tanpa dapat dibuktikan oleh klinik penerima.

**Siapa menandatangani dan memverifikasi apa:**
**Penandatangan** adalah pemilik akun FisioVault (pasien yang mengesahkan keaslian berkas rujukan/rekam medis yang diunggahnya, atau fisioterapis yang menerbitkan PDF hasil evaluasi/program latihan) menggunakan **kunci privat RSA miliknya** dengan konfirmasi password. **Pemverifikasi** adalah penerima dokumen bersama (fisioterapis/dokter di faskes tujuan melalui fitur verifikasi internal FisioVault), pemilik dokumen sendiri, maupun **pembaca PDF pihak ketiga** (Adobe Acrobat Reader, Foxit, Poppler `pdfsig`) yang dapat memeriksa tanda tangan tertanam secara langsung pada berkas PDF tanpa harus bergantung pada server FisioVault.

# 2. Justifikasi Keputusan Desain

\begingroup\footnotesize
\begin{tabular}{@{}>{\raggedright\arraybackslash}p{0.21\textwidth}>{\raggedright\arraybackslash}p{0.25\textwidth}>{\raggedright\arraybackslash}p{0.50\textwidth}@{}}
\toprule
\textbf{Komponen} & \textbf{Pilihan Desain} & \textbf{Justifikasi} \\
\midrule
Format tanda tangan tertanam & \textbf{ISO 32000-1 \texttt{/adbe.pkcs7.detached} (CMS \texttt{SignedData}, RFC 5652)} & Standar industri tanda tangan digital PDF yang dikenali pembaca PDF pihak ketiga (Adobe Reader, Poppler \texttt{pdfsig}). \texttt{pdf-lib} hanya digunakan untuk membaca/menulis objek PDF (mendukung PDF 1.5+ terkompresi), sedangkan seluruh logika penandatanganan dan verifikasi dibangun mandiri. \\
Logika penandatanganan \& verifikasi mandiri & \textbf{\texttt{asn1.js}, \texttt{x509.js}, \texttt{pdfsig.js}} (hanya primitif hash \& RSA dari \texttt{crypto} Node.js) & Memenuhi ketentuan tugas agar logika \emph{signing/verifying} buatan sendiri: menyematkan placeholder \texttt{/ByteRange} dan \texttt{/Contents}, menghitung SHA-256 atas dua segmen \texttt{ByteRange}, menyusun \texttt{signedAttrs} terurut DER (\texttt{contentType}, \texttt{signingTime}, \texttt{messageDigest}), serta menandatangani/memverifikasi memakai RSA-SHA256. \\
Sertifikat \& pembangkitan kunci otomatis & \textbf{X.509 v3 \emph{self-signed} + RSA-2048} (\texttt{ensureSigningIdentity}) & Format CMS PDF mewajibkan sertifikat X.509 penandatangan dengan \texttt{KeyUsage: digitalSignature, nonRepudiation}. Akun baru maupun akun lama tanpa kunci/sertifikat otomatis dibangkitkan saat registrasi, \texttt{/signatures/keys/generate}, atau saat menandatangani. \\
Proteksi kunci privat saat penandatanganan & \textbf{Konfirmasi password (\emph{re-authentication}) + KEK \texttt{scrypt}} & Kunci privat tetap terenkripsi AES-256-GCM berbasis password di DB; penandatanganan selalu meminta password akun agar pencurian cookie sesi tidak cukup untuk memalsukan tanda tangan. \\
Penyimpanan hasil bertanda tangan & \textbf{Salinan baru \texttt{*-signed.pdf} terenkripsi 3 algoritma} & Dokumen asli tetap terjaga sebagai jejak audit, sementara versi bertanda tangan disimpan melalui jalur enkripsi FisioVault (AES/DES/RC4) dan langsung dapat dibagikan lewat fitur Tugas 2. \\
Verifikasi berlapis (internal \& eksternal) & \textbf{Kriptografi CMS + pencocokan sidik jari kunci ke DB} & Mendukung verifikasi PDF milik sendiri, PDF bersama (\texttt{/shares}), dan unggah PDF eksternal (\texttt{/verify-upload}). Pencocokan \texttt{publicKeyFingerprint} ke tabel \texttt{users} memastikan penandatangan benar-benar akun FisioVault terdaftar, bukan sertifikat palsu. \\
\bottomrule
\end{tabular}
\endgroup

# 3. Analisis Keamanan Desain

Pada sistem tanda tangan digital PDF untuk dokumen medis, analisis yang paling tepat adalah **pemodelan ancaman terhadap integritas struktur PDF, keaslian identitas penandatangan, serta batas kepercayaan sertifikat dan server**—karena format PDF memiliki kelas serangan khas (seperti *incremental/shadow attack* dan *self-signed identity spoofing*).

\begingroup\footnotesize
\begin{tabular}{@{}>{\raggedright\arraybackslash}p{0.24\textwidth}>{\raggedright\arraybackslash}p{0.22\textwidth}>{\raggedright\arraybackslash}p{0.50\textwidth}@{}}
\toprule
\textbf{Apa yang Bisa Salah} & \textbf{Dampak Tanpa Proteksi} & \textbf{Mitigasi pada Desain \& Evaluasi Keamanan} \\
\midrule
\textbf{1. Perubahan isi PDF pasca-tanda tangan} (mengubah diagnosis atau nama pasien) & Penerima memercayai dokumen medis yang telah dimanipulasi. & \textbf{Aman.} Verifier menghitung ulang SHA-256 atas \texttt{ByteRange} dan membandingkannya dengan \texttt{messageDigest} di \texttt{signedAttrs} (\texttt{timingSafeEqual}); perubahan 1 byte langsung gagal (\texttt{digestMatches: false}). \\
\textbf{2. Serangan \emph{incremental / trailing bytes}} (menambah objek/halaman di luar \texttt{ByteRange}) & Konten palsu tampil di pembaca PDF sementara hash \texttt{ByteRange} lama tetap cocok. & \textbf{Aman.} Verifier menolak dokumen jika \texttt{ByteRange} tidak mencakup 100\% berkas (\texttt{c + d !== pdfBuffer.length}, \texttt{wholeFileCovered: false}) dan memastikan hanya rentang \texttt{<Contents>} yang dikecualikan. \\
\textbf{3. Pemalsuan identitas (\emph{self-signed CN spoofing})} (penyerang membuat sertifikat sendiri dengan \texttt{CN=pasien\_a}) & Penerima tertipu mengira PDF ditandatangani oleh \texttt{pasien\_a}. & \textbf{Aman di dalam FisioVault.} Verifier mencocokkan \texttt{publicKeyFingerprint} sertifikat ke tabel \texttt{users}; sertifikat palsu terdeteksi sebagai \texttt{registeredSigner: null} dan \texttt{identityMatchesAccount: false}. \\
\textbf{4. Pencurian sesi (\emph{session hijacking})} (penyerang mencuri cookie login) & Penyerang menandatangani PDF atas nama korban. & \textbf{Aman.} Kunci privat terenkripsi KEK turunan password (\texttt{scrypt}); tanpa password akun korban, endpoint \texttt{/sign} menolak (HTTP 401) dan kunci privat tidak dapat dibuka. \\
\textbf{5. Status kepercayaan sertifikat \emph{self-signed} di pembaca pihak ketiga} & Pembaca PDF pihak ketiga menampilkan peringatan \emph{Unknown/Untrusted Issuer}. & \textbf{Batasan yang diakui.} Validasi kriptografi di pembaca pihak ketiga tetap \textbf{Valid} (teruji di Poppler \texttt{pdfsig}), namun rantai kepercayaan perlu impor manual berkas \texttt{.crt} pengguna (\texttt{/certificate/download}). Solusi produksi: menerbitkan \emph{Private CA} FisioVault. \\
\textbf{6. Tidak adanya TSA (RFC 3161) \& pencabutan kunci (CRL/OCSP)} & Waktu tanda tangan bergantung jam server; kunci bocor tidak otomatis ditandai tidak berlaku. & \textbf{Batasan yang diakui.} \texttt{signingTime} saat ini berasal dari server. Pengembangan lanjutan memerlukan integrasi \emph{Time Stamp Authority} (RFC 3161) serta daftar pencabutan sertifikat (CRL/OCSP). \\
\textbf{7. Penandatanganan di sisi server} (kunci privat dibuka sesaat di RAM server) & Server yang dikompromikan penuh dapat menyalahgunakan kunci saat \texttt{/sign} dipanggil. & \textbf{Batasan yang diakui.} Dipilih demi kemudahan penggunaan lintas perangkat tanpa manajemen kunci lokal. Mitigasi lanjutan: penandatanganan \emph{client-side} via Web Crypto API atau token perangkat keras (HSM). \\
\bottomrule
\end{tabular}
\endgroup

**Verifikasi Implementasi:** Seluruh fitur dan skenario serangan telah diuji otomatis melalui **58 kasus uji** (`npm test`), mencakup uji ASN.1 DER & X.509 (`test/crypto/x509.test.js`), penandatanganan & verifikasi PDF + deteksi *tampering* + *incremental attack* (`test/crypto/pdfsig.test.js`), serta alur *end-to-end* API termasuk integrasi berbagi PDF bertanda tangan (Tugas 2+3), pembangkitan kunci otomatis, dan deteksi *CN spoofing* (`test/signatures.test.js`). Pengujian kompatibilitas pihak ketiga menggunakan **Poppler `pdfsig`** menyatakan **`Signature Validation: Signature is Valid.`**
