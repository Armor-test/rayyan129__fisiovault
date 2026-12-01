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
  - \usepackage{longtable}
  - \setlength{\parskip}{3.5pt}
  - \setlength{\parindent}{0pt}
  - \renewcommand{\arraystretch}{1.12}
  - \pagestyle{plain}
---

\begin{center}
{\large\bfseries Laporan Tugas 2 — Berbagi Data Terenkripsi pada FisioVault}\\[3pt]
{\small Mata Kuliah Keamanan Informasi · Institut Teknologi Sepuluh Nopember}\\[2pt]
{\small Rayyan Muhtar Ali (5054251051) · Muhammad Farid Wijdan (5054251042) · \texttt{github.com/rayyan129/fisiovault}}
\end{center}
\vspace{2pt}
\hrule
\vspace{4pt}

# 1. Mengapa Berbagi Data Dibutuhkan pada FisioVault dan Cara Pemanfaatannya

FisioVault adalah aplikasi web tempat **pasien fisioterapi** menyimpan sendiri rekam terapinya—data pribadi (identitas, BPJS, diagnosis), pindaian KTP/BPJS (JPG/PNG), surat rujukan dan rontgen (PDF), program latihan (DOCX), serta video progres gerak (MP4)—secara terenkripsi (AES-256-GCM, DES-CBC, RC4). Pada Tugas 1, data hanya dapat diakses pemiliknya sendiri.

**Kebutuhan berbagi data:** Dalam praktik fisioterapi, pasien sering berpindah fasilitas kesehatan (faskes), berganti fisioterapis, atau meminta *second opinion* dokter rehabilitasi medik. Tenaga medis tujuan membutuhkan akses ke dokumen terapi pasien agar evaluasi berjalan akurat. Tanpa fitur berbagi terenkripsi, pasien terpaksa mengunduh berkas *plaintext* lalu mengirimnya melalui chat/email (kendali akses hilang permanen dan tidak bisa dicabut) atau meminjamkan akunnya (melanggar *least privilege* karena seluruh berkas termasuk KTP ikut terekspos).

**Alur pemanfaatan oleh pengguna:** (1) Fisioterapis (pengguna B) masuk ke FisioVault dan mengajukan permintaan akses ke *username* pasien (pengguna A) beserta catatan keperluan; (2) Pasien meninjau permintaan, memilih hanya dokumen yang relevan (mis. rontgen, surat rujukan, dan data pribadi—tanpa KTP) serta masa berlaku (1–90 hari), lalu menyetujui; sistem membangkitkan kunci simetris acak $K_{\text{share}}$ dan mengenkripsinya memakai kunci publik pengguna B menjadi paket teks `FISIOVAULT-KEY-V1:...`; (3) Pasien menyalin paket tersebut dan mengirimkannya lewat kanal luar (WhatsApp/Email); (4) Fisioterapis menempelkan paket di FisioVault dan memasukkan password akunnya untuk membuka kunci privat, mendekripsi $K_{\text{share}}$, menyimpannya aman di sistem, lalu melihat pratinjau (gambar/data pribadi) atau mengunduh berkas hingga masa berlaku habis atau dicabut pasien.

# 2. Justifikasi Keputusan Desain

\begingroup\footnotesize
\begin{tabular}{@{}>{\raggedright\arraybackslash}p{0.20\textwidth}>{\raggedright\arraybackslash}p{0.25\textwidth}>{\raggedright\arraybackslash}p{0.51\textwidth}@{}}
\toprule
\textbf{Komponen} & \textbf{Pilihan Desain} & \textbf{Justifikasi} \\
\midrule
Enkripsi asimetris pengiriman kunci & \textbf{RSA-2048 + OAEP-SHA256} (\texttt{crypto} bawaan Node.js) & Standar \emph{key transport} untuk payload kecil ($\approx$105 byte; batas OAEP-SHA256 = 190 byte). Bersifat probabilistik dan tahan \emph{chosen-ciphertext attack} (IND-CCA2), tidak seperti PKCS\#1 v1.5 yang rentan Bleichenbacher. Tanpa library eksternal tambahan. \\
Mekanisme berbagi dokumen & \textbf{Kunci per sesi ($K_{\text{share}}$, AES-256) + \emph{envelope re-wrapping}} (\texttt{share\_files}) & Setiap \emph{share} membangkitkan $K_{\text{share}}$ acak 256-bit yang membungkus ulang kunci AES berkas terpilih ($K_{\text{file}}$) dengan AES-256-GCM + AAD (\texttt{share:<id>:file:<fileId>}). Menghindari duplikasi video ratusan MB di disk, menjaga isolasi antar \emph{share}, dan mendukung seleksi berkas granular. \\
Proteksi kunci privat pengguna & \textbf{AES-256-GCM + KEK turunan password (\texttt{scrypt}, salt 32B) + AAD} & Kunci privat RSA tidak pernah tersimpan \emph{plaintext} di DB dan tidak bergantung pada \texttt{FISIOVAULT\_MASTER\_KEY}. Jika DB dan \emph{master key} bocor bersamaan, kunci privat tetap aman tanpa password pengguna. Input password saat klaim sekaligus menjadi \emph{re-authentication}. \\
Penyimpanan aman $K_{\text{share}}$ di sistem & \textbf{\emph{Envelope encryption}} (\texttt{wrapKey} AES-256-GCM + AAD) pasca-klaim & Pra-klaim, $K_{\text{share}}$ dan paket RSA tidak disimpan di DB (hanya \texttt{key\_check = HMAC-SHA256(K\_share, shareId)}) sehingga kanal luar wajib dipakai. Pasca-klaim, $K_{\text{share}}$ dibungkus \emph{master key} dengan AAD \texttt{share:<id>:recipient:<uid>}; buffer kunci di-\emph{zeroing} (\texttt{fill(0)}) setelah dipakai. \\
Pengikatan konteks \& identitas & \textbf{Payload \texttt{\{v,shareId,key\}} + sidik jari SHA-256 (SPKI DER)} & Mengikat \texttt{shareId} di dalam ciphertext RSA mencegah paket kunci dari satu permintaan di-\emph{replay} ke permintaan lain. Sidik jari SHA-256 memungkinkan verifikasi kunci publik secara out-of-band. \\
Siklus hidup akses & \textbf{Masa berlaku (\texttt{expires\_at}) + pencabutan atomik (\texttt{revoke})} & Memastikan akses bersifat sementara. Pencabutan menjalankan transaksi DB yang menghapus \texttt{share\_files} serta mengosongkan \texttt{recipient\_wrapped\_key} dan \texttt{key\_check} sekaligus. \\
\bottomrule
\end{tabular}
\endgroup

# 3. Analisis Keamanan Desain

Karena FisioVault menyimpan rekam medis dan dokumen identitas (KTP, nomor BPJS, diagnosis) yang berisiko tinggi bila bocor, analisis yang paling tepat adalah **pemodelan ancaman (*threat modeling*) terhadap titik kegagalan saat data dibagikan**: kanal pengiriman luar yang tidak terpercaya, manipulasi paket/database, eskalasi hak akses, serta batas kepercayaan terhadap server dan penerima sah.

\begingroup\footnotesize
\begin{tabular}{@{}>{\raggedright\arraybackslash}p{0.24\textwidth}>{\raggedright\arraybackslash}p{0.22\textwidth}>{\raggedright\arraybackslash}p{0.50\textwidth}@{}}
\toprule
\textbf{Apa yang Bisa Salah} & \textbf{Dampak Tanpa Proteksi} & \textbf{Mitigasi pada Desain \& Evaluasi Keamanan} \\
\midrule
\textbf{1. Penyadapan kanal luar} (pesan WhatsApp/Email berisi paket kunci bocor) & Penyadap memperoleh $K_{\text{share}}$ dan membaca dokumen pasien. & \textbf{Aman.} Paket terenkripsi RSA-OAEP-SHA256 dengan kunci publik penerima. Penyadap tidak memiliki kunci privat maupun password penerima, serta tidak lolos autentikasi sesi \texttt{requester\_id}. \\
\textbf{2. Manipulasi / \emph{replay} paket kunci} (bit diubah atau paket \emph{share} 1 dipakai ke \emph{share} 2) & Substitusi kunci atau pembukaan sesi berbagi yang salah. & \textbf{Aman.} Padding OAEP menolak ciphertext termodifikasi; validasi \texttt{decoded.shareId === shareId} dan \texttt{HMAC key\_check} (\texttt{timingSafeEqual}) menolak \emph{replay} lintas permintaan. \\
\textbf{3. Kebocoran DB / pertukaran kolom kunci} (menyalin \texttt{recipient\_wrapped\_key} / \texttt{private\_key\_enc}) & Pengambilalihan akses antar pengguna atau ekstraksi kunci privat. & \textbf{Aman (berlapis).} Kunci privat dienkripsi KEK berbasis password (\texttt{scrypt}), bukan \emph{master key}. Seluruh kunci terbungkus AES-256-GCM terikat AAD (\texttt{userId}, \texttt{shareId}, \texttt{fileId}) sehingga pertukaran baris DB langsung gagal. \\
\textbf{4. Akses file di luar izin / pengguna ketiga} (penerima unduh KTP tak dibagikan, atau user C akses \emph{share} A$\to$B) & Kebocoran dokumen privat di luar persetujuan pasien. & \textbf{Aman.} Endpoint memverifikasi \texttt{requester\_id}, status \texttt{active}, kedaluwarsa (HTTP 410), dan keberadaan \texttt{(share\_id, file\_id)} di \texttt{share\_files} (HTTP 404). Pra-klaim kunci ditolak (HTTP 403). \\
\textbf{5. MITM kunci publik} (server/DB jahat menukar kunci publik penerima sebelum pasien menyetujui) & Pasien mengenkripsi $K_{\text{share}}$ untuk kunci penyerang. & \textbf{Termitigasi sebagian.} UI menampilkan sidik jari SHA-256 kunci publik penerima agar pasien dapat memverifikasinya secara langsung/out-of-band; efektivitas bergantung pada kedisiplinan verifikasi pengguna. \\
\textbf{6. Kompromi penuh server saat akses aktif} (penyerang kuasai RAM + \texttt{FISIOVAULT\_MASTER\_KEY}) & Penyerang dapat membuka \texttt{recipient\_wrapped\_key} dan men-\emph{stream} plaintext. & \textbf{Batasan yang diakui.} Dekripsi \emph{streaming} di server dipilih agar video hingga 1 GB dan pratinjau berjalan efisien. Mitigasi lanjutan: dekripsi \emph{client-side} penuh (Web Crypto API) dan pertukaran kunci efemeral (X25519) untuk \emph{forward secrecy}. \\
\textbf{7. Penyalinan ulang oleh penerima sah} (\emph{analog hole} / tangkapan layar) & Salinan lokal tetap ada setelah akses dicabut. & \textbf{Batasan inheren.} \texttt{revoke} dan kedaluwarsa langsung memutus akses lanjutan ke server dan menghapus kunci tersimpan, namun tidak dapat menghapus plaintext yang sudah diunduh. Seleksi berkas minimal (\emph{least privilege}) meminimalkan eksposur. \\
\bottomrule
\end{tabular}
\endgroup

**Verifikasi:** Seluruh alur fungsional dan skenario ancaman di atas telah diverifikasi oleh **46 tes otomatis** (`npm test`), mencakup uji primitif RSA-OAEP-SHA256 & proteksi kunci privat (`test/crypto/asymmetric.test.js`) serta uji *end-to-end* berbagi gambar (PNG), dokumen (PDF), dan data pribadi (JSON), penolakan akses pra-klaim, salah password, *replay* paket, manipulasi AAD DB, isolasi pengguna ketiga, pencabutan akses, dan kedaluwarsa (`test/shares.test.js`). Seluruh 46 tes lulus.
