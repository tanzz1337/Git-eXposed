# Git-eXposed v2.0.0 FINAL
## Dokumentasi Teknis, Panduan Penggunaan, dan Evaluasi

**Produk:** Git-eXposed  
**Versi:** 2.0.0 FINAL (baseline pengembangan)  
**Jenis:** CLI untuk pemeriksaan paparan metadata Git, analisis repository lokal, secret-pattern scanning, dan pemeriksaan konfigurasi web pasif.

> **Penting:** Gunakan hanya pada aset milik sendiri atau target yang secara eksplisit mengizinkan pengujian. Tool ini bukan exploit framework dan tidak membuktikan bahwa sebuah credential masih aktif. Temuan `[VULN]` adalah indikator/pola yang perlu divalidasi secara aman.

---

# 1. Ringkasan

Git-eXposed menggabungkan dua kelompok pemeriksaan:

1. **Remote web exposure assessment**: memeriksa endpoint metadata `.git` yang dikenal, melakukan discovery terbatas berdasarkan metadata yang ditemukan, mengunduh hanya path metadata yang telah dikonfirmasi terbuka, lalu menganalisis snapshot lokal.
2. **Local repository intelligence**: jika pengguna memiliki repository lokal yang valid, tool dapat menganalisis struktur repository, secret di working tree dan riwayat, konfigurasi Git, branch/tag, file terhapus, objek dangling, dan melakukan validasi temuan.

Tool juga memiliki pemeriksaan pasif terhadap security headers, cookie flags, CORS, server banner, dan metode HTTP yang diiklankan melalui `OPTIONS`.

**Bukan fungsi tool:** login ke layanan, mencoba menggunakan token yang ditemukan, melakukan brute force, menulis konfigurasi server, atau menjalankan metode HTTP berisiko. Batch 16 hanya membaca header `Allow` dari respons OPTIONS; tidak menjalankan metode tersebut.

# 2. Struktur Paket

Paket ZIP menyertakan:
- `Git-eXposed-v2.0.0-FINAL.py` — source utama.
- `README.md` — panduan ringkas untuk GitHub.
- `assets/logo.svg`, `assets/logo.png` — logo.
- `docs/Git-eXposed-v2.0.0-Documentation.md` — dokumentasi teknis (sumber PDF dan DOCX).
- `docs/Git-eXposed-v2.0.0-Manual.pdf` — dokumentasi PDF.
- `docs/Git-eXposed-v2.0.0-Manual.docx` — dokumentasi Word yang dapat diedit.
- `tests/test_git_exposed.py` — unit test offline (server lokal, tanpa akses internet).
- `.github/workflows/ci.yml` — CI (pyflakes, self-test, unit test pada Python 3.8–3.12).
- `requirements.txt`, `.gitignore`, `LICENSE` (MIT).

Output runtime seperti `git_download/` dan laporan JSON dibuat saat tool dijalankan; tidak termasuk dalam paket awal.

# 3. Kebutuhan Sistem dan Instalasi

## 3.1 Platform
- Python 3.
- Git CLI untuk fungsi repository lokal, commit, dan self-diagnostics.
- Koneksi jaringan untuk pemeriksaan target web.
- Termux/Android, Linux, macOS, dan Windows dengan Python serta Git di PATH.

## 3.2 Dependensi
Dependensi Python:
- `requests` — HTTP requests.
- `colorama` — pewarnaan terminal; opsional karena source memiliki fallback tanpa warna.

Git CLI:
- `git` — diperlukan untuk analisis repository dan salah satu pemeriksaan self-test.

## 3.3 Instalasi Termux
```bash
pkg update
pkg install python git
python -m pip install --upgrade pip
python -m pip install requests colorama
```

## 3.4 Instalasi Windows
1. Install Python 3 dan aktifkan opsi penambahan Python ke PATH.
2. Install Git for Windows dan pastikan `git` tersedia di PATH.
3. Buka PowerShell:
```powershell
py -m pip install --upgrade pip
py -m pip install requests colorama
```

## 3.5 Instalasi Linux/macOS
```bash
python3 -m pip install requests colorama
git --version
```

## 3.6 Verifikasi file
Simpan file Python di folder kerja, lalu:
```bash
python Git-eXposed-v2.0.0-FINAL.py --version
python Git-eXposed-v2.0.0-FINAL.py --self-test
```
Pada sistem yang menggunakan `python3`, ganti `python` menjadi `python3`.

# 4. Cara Penggunaan

## 4.1 Jalankan tool
```bash
python Git-eXposed-v2.0.0-FINAL.py
```

Tool meminta base URL target. Masukkan host atau URL dasar:
```text
example.org
```
atau
```text
https://example.org
```
Program menormalisasi URL tanpa skema menjadi HTTPS. URL harus berupa HTTP(S), tidak boleh mengandung username/password, query string, atau fragment.

## 4.2 Alur utama
1. Banner dan peringatan penggunaan resmi ditampilkan.
2. Tool memeriksa apakah proses berjalan sebagai root/admin (informasi saja; root tidak diperlukan).
3. Pengguna memasukkan target URL.
4. Pemeriksaan 23 path metadata Git statis dilakukan.
5. Jika ada metadata valid, tool mencoba discovery tambahan terbatas berdasarkan nama branch/reference/pack yang dibaca dari metadata.
6. Tool menampilkan URL/email/IP/Base64 yang cocok dengan regex generik dari konten metadata. Nilai penuh dapat muncul di terminal.
7. Tool meminta persetujuan sebelum mengunduh metadata yang telah dikonfirmasi.
8. Hasil disimpan ke `git_download/<host>/.git/`.
9. Tool memeriksa apakah hasil tersebut dapat dibaca sebagai repository Git lengkap.
10. Batch 17 menganalisis metadata lokal dan menghasilkan `metadata_intelligence_report.json`.
11. Jika exposure Git ditemukan, tersedia prompt `list`, `view`, atau `exit` untuk commit. Snapshot metadata parsial mungkin tidak memiliki objek commit sehingga operasi ini dapat dinyatakan tidak tersedia. Jika download dilewati atau gagal, `list` dan `view` diblokir (tidak membaca direktori kerja).
12. Jika snapshot terbaca sebagai repository Git, tool menawarkan membuka menu Repository Analysis (Bagian 6) pada repository hasil unduhan.
13. Pengguna dapat memilih menjalankan menu Web Exposure Intelligence (Batch 14–16).

Jika tidak ada satu pun respons HTTP yang diterima, tool menampilkan peringatan bahwa target tidak terjangkau dan hasil tidak meyakinkan.

## 4.3 Perintah CLI
```bash
python Git-eXposed-v2.0.0-FINAL.py --help
python Git-eXposed-v2.0.0-FINAL.py --version
python Git-eXposed-v2.0.0-FINAL.py --self-test
python Git-eXposed-v2.0.0-FINAL.py
python Git-eXposed-v2.0.0-FINAL.py --url https://example.org --non-interactive --yes --web --json hasil.json
python Git-eXposed-v2.0.0-FINAL.py --repo /path/ke/repository
```

| Opsi | Fungsi |
|---|---|
| `--url URL` | Target base URL; melewati prompt URL. |
| `--yes` | Otomatis menyetujui download metadata yang telah dikonfirmasi. |
| `--web` | Menjalankan penilaian web lengkap (Batch 14–16) tanpa prompt. |
| `--non-interactive` | Tanpa prompt dan menu; memerlukan `--url`. Download hanya jika `--yes`. |
| `--json FILE` | Menulis ringkasan JSON (nilai secret tidak disertakan); memerlukan `--url`. |
| `--repo PATH` | Membuka menu Repository Analysis untuk repository Git lokal. |
| `--version`, `--self-test` | Versi dan pemeriksaan lokal tanpa jaringan. |

Exit code pada `--non-interactive`: `0` tidak ada temuan, `1` ada exposure, `2` error atau target tidak terjangkau.

`--self-test` adalah pemeriksaan lokal terbatas; tidak melakukan scan jaringan dan tidak menguji semua fitur terhadap server nyata. Unit test offline tersedia di folder `tests/`: `python -m unittest discover -s tests`.

# 5. Dokumentasi Setiap Batch

Nomor batch mengikuti roadmap pengembangan. Beberapa batch awal tidak memiliki komentar bernomor di source akhir karena merupakan fondasi/penambahan bertahap. Deskripsi batch tersebut dirangkum dari fungsi yang ada di source dan riwayat pengembangan. Batch 13 memang sengaja dilewati dan bukan modul yang tersedia.

## Batch 1 — Git Exposure Detection (fondasi)
**Tujuan:** memeriksa apakah endpoint metadata Git dapat dibaca melalui HTTP.

**Cara kerja saat ini:** scanner memeriksa daftar path `.git` statis dan memvalidasi konten agar HTTP 200 dengan halaman HTML fallback tidak langsung dianggap metadata Git. Hasil valid diberi `[VULN]`; hasil tidak terkonfirmasi diberi pesan status HTTP/konten. Respons redirect (3xx) tidak diikuti; jika tidak ada temuan tetapi ada redirect, tool memberi peringatan kemungkinan false negative. File generik (`description`, `exclude`, `COMMIT_EDITMSG`) hanya dihitung jika file Git yang kuat (misalnya `HEAD`, `config`, atau `index`) sudah terkonfirmasi.

**Kelebihan**
- Memeriksa konten, bukan hanya status 200.
- Menggunakan TLS verification, timeout, batas ukuran respons, dan tidak mengikuti redirect.
- Menampilkan path yang benar-benar terkonfirmasi.

**Kekurangan**
- Daftar awal tetap terbatas pada path yang telah didefinisikan.
- WAF, rate limit, routing, atau konfigurasi server dapat menghasilkan false negative/false positive yang memerlukan review.
- Tidak mengukur dampak bisnis atau membuktikan semua isi repository terbuka.

## Batch 2 — Metadata Content Extraction & Download Workflow (fondasi)
**Tujuan:** mengekstrak indikator teks dasar dan menyediakan alur pengambilan metadata yang sudah dikonfirmasi.

**Fungsi:** regex URL, email, IPv4/IPv6, Base64; decoding Base64 sederhana; prompt persetujuan; unduhan path yang dikonfirmasi ke `git_download/<host>/.git/`; validasi snapshot.

**Kelebihan**
- Tidak mengunduh seluruh situs atau melakukan mirror buta.
- Hanya mengunduh path yang scanner sebelumnya konfirmasi.
- Menampilkan jumlah file, ukuran, dan path output.

**Kekurangan**
- URL/email/IP/Base64 yang cocok regex belum tentu sensitif.
- Snapshot metadata bukan repository lengkap jika `objects/`/packfile tidak tersedia.
- Nilai URL dapat memuat credential dan output terminal menampilkan nilai penuh; jaga output sebagai data sensitif.

## Batch 3 — Enhanced Secret Detection
**Tujuan:** mencari pola credential/secret pada file teks lokal.

**Pola yang didukung antara lain:** AWS access key, Google API key, GitHub/GitLab token, Slack token/webhook, Discord webhook, Stripe, SendGrid, Twilio, NPM, PyPI, private-key marker, database URL credential, JWT, dan assignment secret generik.

**Kontrol pemindaian:** mengecualikan direktori umum seperti `.git`, `node_modules`, `vendor`, virtualenv; melewati symlink, file biner, dan file lebih dari 2 MiB; maksimum 500 temuan; deduplikasi; nomor baris; confidence HIGH/MEDIUM/LOW.

**Kelebihan**
- Banyak format credential umum.
- Menunjukkan file dan nomor baris.
- Mengurangi noise dengan placeholder filtering dan pembatasan file.

**Kekurangan**
- Regex dapat melewatkan format token baru atau custom.
- Pattern match tidak memvalidasi apakah secret aktif.
- File besar, binary, direktori yang dikecualikan, dan lebih dari 500 temuan tidak dipindai sepenuhnya.
- Source saat ini menampilkan nilai secret penuh untuk temuan lokal; jangan membagikan output tanpa sanitasi.

## Batch 4 — Git Repository Analysis
**Tujuan:** menganalisis repository lokal yang valid.

**Fungsi:** overview branch/commit/tracked files/status/tags; scan baris tambahan dalam riwayat commit (batas default 100 commit); detail commit; perubahan file terbaru.

**Kelebihan**
- Menggunakan Git CLI dengan argumen terpisah, bukan shell command gabungan.
- Perintah Git dijalankan dengan fsmonitor, hooks, dan pager dinonaktifkan karena metadata berasal dari server yang tidak tepercaya.
- Membatasi jumlah commit untuk menjaga waktu.
- Remote URL tidak dicetak pada overview untuk mengurangi kebocoran credential.

**Kekurangan**
- Memerlukan Git CLI dan repository lengkap.
- Riwayat dibatasi; temuan yang lebih tua dari jangkauan scan dapat terlewat.
- Shallow clone atau metadata snapshot parsial membatasi analisis.

## Batch 5 — Dihapus
Batch 5 (Repository Status & Recovery) tidak lagi disertakan pada rilis ini. Tool tidak memiliki fitur yang mengubah working tree.

## Batch 6 — CLI & Finding Output Refinement (riwayat pengembangan)
**Tujuan:** meningkatkan keterbacaan hasil dan klasifikasi temuan.

**Fungsi yang terintegrasi:** label `[VULN]`/`[NOT VULN]`, confidence untuk secret scan, deduplikasi temuan, filtering placeholder, dan format output yang lebih konsisten.

**Kelebihan**
- Mengurangi duplikasi dan contoh placeholder.
- Confidence memberi konteks awal.
- Output lebih mudah dibaca.

**Kekurangan**
- Confidence bukan skor probabilitas terkalibrasi.
- Filter placeholder dapat melewatkan nilai yang tampak seperti contoh tetapi sebenarnya dipakai.
- Label `[VULN]` tetap harus ditinjau manusia.

## Batch 7 — Scan Performance & Reliability Controls (riwayat pengembangan)
**Tujuan:** membatasi penggunaan resource dan meningkatkan ketahanan scan file.

**Fungsi:** batas ukuran file, skip binary/symlink, progress, durasi scan, penanganan file tidak terbaca, batas temuan, deduplikasi.

**Kelebihan**
- Mengurangi risiko pemindaian file sangat besar atau binary.
- Memberi ringkasan durasi dan file yang dilewati.
- Mencegah temuan membengkak tanpa batas.

**Kekurangan**
- Batas tersebut dapat membuat sebagian data tidak diperiksa.
- Tidak ada jaminan performa identik pada semua perangkat; Termux dengan storage lambat tetap dapat lebih lambat.

## Batch 8 — Advanced Git Exposure Analysis
**Tujuan:** memperluas pemeriksaan repository lokal.

**Fungsi:** audit konfigurasi Git (credential helper, extraheader, hooksPath, include, LFS filter); analisis branch/tag; pencarian file terhapus dalam history; `git fsck` dan pemeriksaan dangling/unreachable blobs untuk pola secret.

**Kelebihan**
- Dapat menemukan informasi yang tidak tampak di working tree.
- Menambah konteks konfigurasi dan objek Git.
- Membantu mengidentifikasi secret pada blob yang tidak lagi reachable.

**Kekurangan**
- Memerlukan repository lokal dan Git.
- Pemeriksaan dangling object dibatasi ukuran blob dan ketersediaan object.
- Tidak semua konfigurasi bermasalah otomatis berarti exploitable.

## Batch 9 — Advanced Secret Intelligence
**Tujuan:** menggabungkan temuan secret dari working tree, Git history, dan dangling objects.

**Fungsi:** korelasi secret, first/last seen, historical tracking, occurrence mapping, unified report.

**Kelebihan**
- Mengurangi duplikasi lintas sumber.
- Menunjukkan lokasi/commit/object terkait.
- Menyorot secret yang sudah dihapus dari working tree tetapi masih ada di history.

**Kekurangan**
- Batas riwayat dan objek tetap berlaku.
- First/last seen hanya berdasarkan data yang berhasil diperiksa, bukan keseluruhan umur secret.
- Tidak memverifikasi validitas credential.

## Batch 10 — Dynamic Git Metadata Discovery
**Tujuan:** menemukan reference dan artefak tambahan berdasarkan metadata yang benar-benar diungkap server.

**Fungsi:** membaca `HEAD`, `info/refs`, `packed-refs`, dan `objects/info/packs`, lalu membuat pemeriksaan path lanjutan berdasarkan nama ref/pack yang ditemukan. Jumlah pemeriksaan dinamis dibatasi.

**Kelebihan**
- Tidak hanya mengandalkan daftar endpoint statis.
- Discovery berbasis bukti metadata yang sudah didapat, bukan brute force hash.
- Dapat menemukan branch/ref/pack yang tidak tercantum pada daftar awal.

**Kekurangan**
- Discovery dibatasi jumlah path dan informasi yang dipublikasikan server.
- Server dapat menyembunyikan refs atau menolak path.
- Packfile yang besar/terproteksi/belum terungkap tidak otomatis dapat diambil.

## Batch 11 — Advanced Repository Intelligence & Reporting
**Tujuan:** klasifikasi risiko, discovery file sensitif, ringkasan, dan ekspor laporan.

**Fungsi:** severity secret, penemuan file sensitif (misalnya `.env`, key/cert, SQL/backup sesuai daftar scanner), advanced summary, ekspor JSON/TXT.

**Kelebihan**
- Menyusun temuan menjadi ringkasan yang lebih siap ditinjau.
- Menyediakan format ekspor.
- Membantu prioritisasi.

**Kekurangan**
- Severity merupakan klasifikasi heuristik, bukan CVSS penuh.
- File sensitif yang ditemukan belum tentu dapat diakses publik atau berisi rahasia.
- JSON/TXT dapat mengandung data sensitif; simpan dengan akses terbatas.

## Batch 12 — Passive Finding Validation
**Tujuan:** memvalidasi konteks temuan secara pasif dan mengurangi false positive.

**Fungsi:** validasi pola secret, placeholder, konteks baris, korelasi history, validasi bukti HTTP yang tersedia, deduplikasi, laporan JSON/TXT.

**Kelebihan**
- Menambah konteks sebelum temuan diprioritaskan.
- Membedakan placeholder dari nilai yang lebih meyakinkan.
- Memudahkan ekspor hasil validasi.

**Kekurangan**
- Validasi pasif bukan pengujian autentikasi/aktivitas credential.
- Validasi HTTP memerlukan bukti yang tersedia dan tidak menggantikan review manual.
- Tidak semua temuan dapat diputuskan otomatis.

## Batch 13 — Dilewati
Batch 13 pernah direncanakan sebagai Professional Reporting & Evidence Management, tetapi secara eksplisit dilewati sesuai keputusan proyek. Karena itu, jangan menganggap modul khusus Batch 13 tersedia pada v2.0.0.

## Batch 14 — Advanced Web Exposure Intelligence
**Tujuan:** memperluas pemeriksaan endpoint web yang berpotensi mengekspos file/metadata sensitif.

**Fungsi:** daftar path web exposure yang dibatasi, request GET pasif, validasi status/konten, batas respons dan tanpa mengikuti redirect.

**Kelebihan**
- Lebih luas dari pemeriksaan `.git` awal.
- Memeriksa signature/konten agar status HTTP saja tidak cukup.
- Batas ukuran dan timeout mengurangi risiko request tak terkendali.

**Kekurangan**
- Daftar endpoint bukan inventaris seluruh kemungkinan file.
- WAF, routing, dan custom path dapat menghasilkan false negative.
- Pemeriksaan GET tetap menghasilkan request ke server; jalankan hanya dengan izin.

## Batch 15 — Advanced Remote Secret Intelligence
**Tujuan:** mencari pola secret pada respons teks remote yang telah diperoleh melalui pemeriksaan pasif.

**Fungsi:** memeriksa konten teks respons yang relevan, dengan batas respons 256 KiB dan batas temuan.

**Kelebihan**
- Dapat mengidentifikasi secret yang terpapar pada file teks publik.
- Tidak melakukan login atau mencoba credential.
- Menggunakan batas konten.

**Kekurangan**
- Hanya memeriksa respons yang terjangkau dan sesuai batas.
- Tidak memindai konten binary atau respons besar secara penuh.
- Regex match bukan bukti credential aktif.

## Batch 16 — Security Misconfiguration Detection
**Tujuan:** meninjau beberapa konfigurasi keamanan web melalui HTTP response.

**Pemeriksaan:** Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, HSTS pada HTTPS, Server banner, X-Powered-By, cookie Secure/HttpOnly/SameSite, CORS wildcard dan kombinasi credentials, serta metode yang diiklankan melalui OPTIONS.

**Kelebihan**
- Pasif dan tidak mengubah konfigurasi.
- Memberi severity dan rekomendasi.
- Memeriksa beberapa kontrol umum dalam satu assessment.

**Kekurangan**
- Header yang hilang tidak selalu berarti kerentanan yang dapat dieksploitasi.
- CORS perlu ditinjau bersama origin, credential, dan konteks aplikasi.
- `Allow` dari OPTIONS hanya menunjukkan metode yang diiklankan; bukan bukti metode tersebut benar-benar dapat digunakan.
- Pemeriksaan cookie hanya dapat menilai cookie yang dikirim dalam respons yang diperiksa.

## Batch 17 — Metadata Intelligence & Repository Completeness
**Tujuan:** menganalisis metadata `.git` yang telah diunduh.

**Fungsi:** parse HEAD, config, FETCH_HEAD, ORIG_HEAD, description, packed-refs, refs, logs/reflog; menganalisis remote dan indikasi embedded credentials dengan redaksi di laporan; pemetaan reference; inventory loose objects/pack files; penilaian kelengkapan; membuat `metadata_intelligence_report.json`.

**Kelebihan**
- Mengubah snapshot metadata menjadi laporan terstruktur.
- Menjelaskan apakah snapshot berpotensi menjadi repository lengkap.
- Redaksi credential di JSON report.

**Kekurangan**
- Tidak dapat merekonstruksi source code bila Git objects/packfiles tidak tersedia.
- Analisis dibatasi file metadata yang berhasil diunduh.
- Credential yang tampil pada output batch lain masih perlu penanganan aman.

## Batch 18 — Final Integration & Quality Assurance
**Tujuan:** menyediakan self-diagnostics lokal dan memeriksa beberapa integrasi penting.

**Self-test memeriksa:** registry pola secret, normalisasi URL dan penolakan credential di URL target, smoke test secret sintetis, parser Batch 17 + redaksi, Git executable, serta keberadaan integrasi menu Batch 14–16.

**Kelebihan**
- Bisa dijalankan tanpa target jaringan.
- Menguji beberapa fungsi inti dengan data sintetis.
- Mengembalikan exit code gagal jika pemeriksaan gagal.

**Kekurangan**
- Bukan full regression test untuk semua fungsi.
- Tidak menguji server nyata, semua endpoint, semua format secret, atau semua skenario Termux.
- PASS tidak berarti tool bebas bug atau telah tersertifikasi.

# 6. Menu Analisis Repository Lokal

Menu `GIT REPOSITORY ANALYSIS` berisi:
1. Repository overview.
2. Scan working tree for secrets.
3. Scan Git history for secrets.
4. List recent commits.
5. Review recent file changes.
6. Audit Git configuration.
7. Analyze branches and tags.
8. Find deleted files in Git history.
9. Inspect Git objects and dangling secrets.
10. Secret Intelligence.
11. Advanced Repository Intelligence.
12. Finding Validation.
13. Return.

Opsi 6 (Audit Git configuration) memeriksa keberadaan beberapa key konfigurasi berisiko (`credential.helper`, `core.hooksPath`, `http.extraHeader`, dll — nilainya tidak ditampilkan) dan secara khusus menandai jika `http.sslVerify` diset ke `false` (verifikasi sertifikat TLS dimatikan).

Menu ini digunakan pada repository lokal yang valid; bukan semua pilihan otomatis tersedia pada metadata snapshot parsial.

**Cara membuka menu:** (a) otomatis ditawarkan setelah download jika snapshot terbaca sebagai repository Git, atau (b) jalankan dengan `--repo PATH` pada repository lokal. Semua perintah Git dijalankan dengan fsmonitor, hooks, dan pager dinonaktifkan.

# 7. Output dan Lokasi File

## 7.1 Metadata download
```text
git_download/
└── <hostname>/
    └── .git/
        ├── HEAD
        ├── config
        ├── refs/
        ├── logs/
        └── ...
```

## 7.2 Batch 17 report
```text
git_download/
└── <hostname>/
    └── metadata_intelligence_report.json
```

Laporan dibuat setelah metadata berhasil diunduh. Field report merangkum metadata, refs, reflog, remote, object inventory, dan completeness assessment. Credential tertanam pada remote URL disamarkan dalam report.

## 7.3 Report lain
Menu Batch 11 dan Batch 12 menyediakan ekspor JSON/TXT ke direktori kerja repository sesuai pilihan menu.

# 8. Memahami Status Temuan

- `[VULN]`: pola/indikator atau metadata terkonfirmasi sesuai validasi scanner. Bukan bukti otomatis bahwa credential aktif atau sistem dapat dieksploitasi.
- `[NOT VULN]`: tidak ada pola/indikator yang dikonfirmasi pada ruang lingkup pemeriksaan itu. Bukan bukti bahwa target bebas kerentanan.
- `HIGH/MEDIUM/LOW`: klasifikasi heuristik tool untuk membantu triase; bukan CVSS.
- `Confidence`: tingkat keyakinan pola berdasarkan tipe dan konteks; bukan probabilitas statistik.

# 9. Kelebihan Umum

1. Menggabungkan pemeriksaan remote exposure dan analisis repository lokal.
2. Mendukung berbagai pola secret populer.
3. Memiliki analisis working tree, Git history, dan dangling objects.
4. Menggunakan batas ukuran, timeout, validasi konten, dan TLS verification pada request utama.
5. Menyediakan laporan JSON/TXT pada modul tertentu.
6. Memiliki metadata completeness assessment.
7. Dapat berjalan tanpa `colorama` (warna dinonaktifkan).
8. Memiliki self-test lokal.

# 10. Kekurangan dan Batasan Umum

1. Berbasis regex sehingga dapat menghasilkan false positive dan false negative.
2. Tidak memvalidasi apakah credential aktif.
3. Beberapa scan dibatasi jumlah commit, ukuran file/respons, dan jumlah temuan.
4. Snapshot `.git` parsial tidak cukup untuk membaca commit/source code.
5. Penilaian severity dan confidence bersifat heuristik.
6. Self-test belum merupakan full test suite.
7. Output terminal pada beberapa scanner dapat memuat nilai credential penuh.
8. Pemeriksaan security header tidak sama dengan penetration test atau audit konfigurasi lengkap.

# 11. Praktik Aman dan Rekomendasi

- Dapatkan izin tertulis dan tetapkan scope sebelum scan.
- Gunakan target uji milik sendiri untuk pengembangan.
- Jangan pernah mencoba login/menggunakan credential yang ditemukan.
- Jika menemukan token nyata, perlakukan sebagai bocor: laporkan melalui kanal resmi pemilik, revoke/rotate oleh pemilik, dan jangan menyimpan atau menyebarkan nilainya.
- Jangan unggah laporan mentah ke issue publik; lakukan sanitasi.
- Jalankan fitur recovery hanya pada salinan repository setelah backup.
- Simpan folder `git_download/` dan laporan dengan permission terbatas.
- Catat tanggal, target yang diizinkan, versi tool, dan batas pemeriksaan untuk setiap assessment.

# 12. Troubleshooting

**`ModuleNotFoundError: requests`**
```bash
python -m pip install requests
```

**Warna tidak muncul**
Install `colorama`; tanpa package tersebut tool tetap dapat berjalan tanpa warna.

**`git` tidak ditemukan**
Install Git, lalu pastikan `git --version` berhasil dari terminal yang sama.

**Commit list/view gagal pada snapshot**
Kemungkinan metadata berhasil diunduh tetapi `.git/objects` atau packfiles tidak tersedia. Ini bukan otomatis bug commit viewer; snapshot belum lengkap.

**HTTP 200 tetapi HTML**
Kemungkinan server mengembalikan fallback page. Tool seharusnya tidak menganggapnya metadata Git tanpa signature yang sesuai.

**TLS error**
Pastikan target benar dan sertifikat valid. Jangan menonaktifkan verifikasi TLS sebagai jalan pintas.

**Self-test gagal**
Simpan output lengkap (tanpa credential), catat OS/Python/Git version, dan laporkan pemeriksaan mana yang FAIL.

# 13. Status Rilis

Git-eXposed v2.0.0 FINAL adalah baseline pengembangan. Label FINAL menunjukkan baseline paket/roadmap saat ini, bukan klaim bahwa seluruh kemungkinan bug telah dihilangkan. Pengembangan berikutnya sebaiknya memakai source ini sebagai basis dan melakukan perubahan terukur dengan regression test untuk mencegah hilangnya fitur.

---

**Dokumentasi disusun berdasarkan source `Git-eXposed-v2.0.0-FINAL.py` yang dipaketkan.** Fitur yang tidak ada pada source tidak boleh dianggap tersedia hanya karena pernah masuk roadmap.
