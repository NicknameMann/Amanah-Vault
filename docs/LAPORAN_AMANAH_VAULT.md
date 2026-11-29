# LAPORAN PROYEK AKHIR KEAMANAN DATA / KRIPTOGRAFI TERAPAN
## AMANAH Vault: Sistem Perlindungan & Pemulihan Dokumen Digital Berbasis AES-256-GCM dan Shamir Secret Sharing (Threshold 3-of-5)

---

**Disusun Oleh:**
- Nama / NIM : `[Nama Anggota 1]` (`[NIM 1]`)
- Nama / NIM : `[Nama Anggota 2]` (`[NIM 2]`)
- Nama / NIM : `[Nama Anggota 3]` (`[NIM 3]`)

**Program Studi:** `[Program Studi]`  
**Fakultas:** `[Fakultas]`  
**Universitas:** `[Nama Universitas]`  
**Tahun:** `2026`

---

## DAFTAR ISI
1. BAB I PENDAHULUAN
2. BAB II METODOLOGI & LANDASAN TEKNOLOGI
3. BAB III ANALISIS DAN RANCANGAN SISTEM
4. BAB IV HASIL IMPLEMENTASI, PENGUJIAN, DAN EVALUASI
5. BAB V KESIMPULAN
6. DAFTAR PUSTAKA

---

## BAB I
## PENDAHULUAN

### 1.1 Latar Belakang
Kebutuhan penyimpanan dan pertukaran dokumen digital sensitif—seperti berkas administrasi, laporan keuangan, kontrak, dan arsip gambar—terus meningkat seiring digitalisasi proses kerja di organisasi maupun perguruan tinggi. Dokumen yang disimpan dalam bentuk teks polos (*plaintext*) sangat rentan terhadap kebocoran data apabila media penyimpanan atau server diakses oleh pihak yang tidak berwenang.

Untuk mengatasi hal tersebut, enkripsi simetris seperti *Advanced Encryption Standard* (AES) lazim digunakan. Namun, pendekatan enkripsi konvensional dengan satu kunci tunggal (*single-key*) memunculkan dua masalah baru: (1) **titik kegagalan tunggal (*single point of failure*)**—jika kunci hilang, dokumen tidak dapat dipulihkan selamanya; dan (2) **konsentrasi wewenang**—satu pemegang kunci dapat membuka dokumen sensitif secara sepihak tanpa persetujuan pihak lain. Selain itu, enkripsi tanpa autentikasi tidak mampu mendeteksi apakah berkas terenkripsi (*ciphertext*) telah dimodifikasi (*tampering*) sebelum didekripsi.

Sebagai solusi atas permasalahan tersebut, proyek ini merancang dan membangun **AMANAH Vault**, sebuah aplikasi web perlindungan dan pemulihan dokumen digital yang menggabungkan **AES-256-GCM** (*Authenticated Encryption with Associated Data*) dan **Shamir Secret Sharing (Threshold 3-of-5)** di atas medan hingga $\text{GF}(2^8)$. Kunci enkripsi 256-bit dibuat secara acak per dokumen, langsung dipecah menjadi 5 potongan (*share*) untuk didistribusikan ke 5 pemegang berbeda, dan **dihapus dari memori server (*zeroization*)** sehingga server maupun basis data tidak pernah menyimpan kunci dekripsi. Pemulihan dokumen hanya dapat dilakukan apabila minimal 3 dari 5 pemegang kunci menggabungkan *share* mereka (*quorum*), serta keutuhan data diverifikasi melalui *Authentication Tag* 128-bit dan digest **SHA-256**.

### 1.2 Rumusan Masalah
1. Bagaimana merancang dan membangun sistem perlindungan dokumen digital berbasis **AES-256-GCM** dan **Shamir Secret Sharing (3-of-5)** agar kunci dekripsi tidak disimpan di server?
2. Bagaimana memastikan berkas yang telah dienkripsi dan dipulihkan kembali memiliki keutuhan 100% (*lossless*), ukuran *ciphertext* tanpa *overhead* berlebih, kinerja yang efisien pada berbagai ukuran *payload*, serta mampu mendeteksi manipulasi data (*tampering*) dan menolak pemulihan di bawah ambang batas kuorum (`< 3` *share*)?

### 1.3 Batasan Masalah
1. Skema kriptografi yang digunakan adalah **AES-256-GCM** (kunci 256-bit, *nonce* 96-bit, *authentication tag* 128-bit) dan **Shamir Secret Sharing** dengan ambang batas tetap **3-dari-5** di medan hingga $\text{GF}(2^8)$ (polinomial ireduksibel `0x11B`).
2. Format berkas yang didukung dibatasi pada `.pdf`, `.docx`, `.xlsx`, `.txt`, `.jpg`/`.jpeg`, dan `.png` dengan ukuran maksimum **50 MB** per dokumen (divalidasi dengan *magic bytes*).
3. Aplikasi dibangun dalam arsitektur web **React + Vite** (frontend), **Python FastAPI** (backend), dan **SQLite** sebagai penyimpanan metadata bawaan (mendukung **PostgreSQL** opsional melalui `DATABASE_URL`).
4. Evaluasi kualitas proyek kriptografi dinilai dari 4 aspek utama pada minimal 10 *payload* berukuran berbeda: keutuhan 100% (*lossless* SHA-256), *overhead* ukuran berkas, tren waktu proses & memori, serta deteksi manipulasi & uji seluruh kombinasi kunci.

### 1.4 Tujuan
1. Merancang dan mengimplementasikan aplikasi **AMANAH Vault** untuk enkripsi dokumen dan distribusi kunci berbasis ambang batas (3-of-5).
2. Menguji seluruh fungsionalitas keamanan web (OWASP) serta mengevaluasi kinerja, keutuhan data (*lossless*), *overhead* ukuran, integritas (`InvalidTag`), dan pemulihan kunci pada **10 ukuran *payload* berbeda** (1 KB hingga 50 MB).

### 1.5 Manfaat
- **Bagi Penulis / Tim:** Menerapkan konsep kriptografi modern (AEAD AES-GCM, aritmetika $\text{GF}(2^8)$ pada Shamir Secret Sharing, *constant-time comparison*, dan *memory zeroization*) ke dalam sistem web nyata.
- **Bagi Pengguna / Organisasi:** Menghilangkan risiko kebocoran atau kehilangan kunci tunggal pada dokumen sensitif melalui mekanisme persetujuan kolektif minimal 3 dari 5 pihak.
- **Bagi Pengembangan Keilmuan:** Menjadi referensi implementasi sistem manajemen dokumen terenkripsi tanpa penyimpanan kunci di sisi server (*zero-key-at-rest*).

---

## BAB II
## METODOLOGI & LANDASAN TEKNOLOGI

### 2.1 Metode Pengumpulan Data
Pengumpulan data dan acuan dilakukan melalui:
1. **Studi Pustaka:** Mengkaji standar NIST SP 800-38D (AES-GCM), algoritma *Shamir Secret Sharing* (Adi Shamir, 1979) di medan $\text{GF}(2^8)$, fungsi hash SHA-256, serta panduan keamanan aplikasi web OWASP.
2. **Pengujian Eksperimental Terukur:** Menyiapkan 10 *payload* uji nyata pada direktori `dataset_uji_10_payload/` dengan ukuran bertingkat (`1 KB` s.d. `49 MB` / `51.380.199 byte`) lintas format berkas yang didukung aplikasi (`.txt`, `.docx`, `.pdf`, `.xlsx`, `.jpg`, `.png`) untuk mengukur metrik kinerja dan integritas secara otomatis maupun manual di browser.

### 2.2 Metode Pengembangan Sistem
Sistem dikembangkan menggunakan pendekatan **Iterative Prototyping & Security Hardening**:
1. **Analisis Kebutuhan & Desain Kriptografi:** Menetapkan skema AES-256-GCM + Shamir 3-of-5 dan pemisahan penyimpanan (*ciphertext* di disk, metadata di DB, *share* diunduh ke pemegang).
2. **Implementasi Mesin Kriptografi & API:** Membangun modul `crypto_engine.py`, `database.py`, `security.py`, dan `main.py` pada FastAPI.
3. **Implementasi Antarmuka Web:** Membangun UI interaktif berbasis React + Vite dengan fitur *drag-and-drop*, indikator kuorum, *Integrity Monitor*, dan simulasi *tampering*.
4. **Pengujian Keamanan & Evaluasi 10 Payload:** Menjalankan 11 skenario uji otomatis (`UJI-01` s.d. `UJI-09` + `WEB-SEC-01` s.d. `WEB-SEC-06`) serta evaluasi 10 *payload*.

### 2.3 Alat dan Teknologi
| Komponen | Teknologi yang Digunakan |
|---|---|
| **Backend & API** | Python 3.12, FastAPI, Uvicorn, Pydantic |
| **Kriptografi** | `cryptography` (AESGCM 256-bit), implementasi Shamir Secret Sharing $\text{GF}(2^8)$ (`0x11B`), `hashlib` (SHA-256), `hmac.compare_digest` |
| **Basis Data Metadata** | SQLite (bawaan, `backend/storage/amanah_metadata.db`), dukungan opsional PostgreSQL (`psycopg[binary]`) |
| **Frontend** | React 18, Vite 8, CSS kustom |
| **Keamanan & Deployment** | Middleware OWASP headers, *sliding-window rate limiter*, *body/concurrency limiter*, Bearer Token (mode produksi), template Nginx TLS (`deploy/nginx-amanah-vault.conf`) |
| **Pengujian & Evaluasi** | `unittest`, `httpx` / `TestClient`, `tracemalloc`, `time.perf_counter`, ekspor CSV & grafik SVG |

### 2.4 Jadwal Kegiatan
| No | Kegiatan | M1 | M2 | M3 | M4 | M5 | M6 |
|---:|---|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | Studi pustaka & analisis kebutuhan kriptografi | X | | | | | |
| 2 | Perancangan arsitektur, skema DB, & UI | | X | | | | |
| 3 | Implementasi backend, mesin kriptografi, & frontend | | | X | X | | |
| 4 | Hardening keamanan OWASP & pengujian otomatis | | | | | X | |
| 5 | Evaluasi 10 *payload*, grafik, & penyusunan laporan | | | | | | X |

---

## BAB III
## ANALISIS DAN RANCANGAN SISTEM

### 3.1 Analisis Kebutuhan
#### Kebutuhan Fungsional
| Kode | Kebutuhan | Aktor |
|---|---|---|
| F-01 | Mengunggah dan mengenkripsi dokumen (maks. 50 MB) menggunakan AES-256-GCM | Pengguna / Pengunggah |
| F-02 | Memecah kunci AES 256-bit menjadi 5 berkas `.share` (Shamir 3-of-5) dan mengunduh masing-masing dengan label pemegang | Pengguna / Pengunggah |
| F-03 | Menampilkan daftar dokumen terenkripsi dari basis data tanpa menyimpan kunci dekripsi | Pengguna |
| F-04 | Memulihkan dokumen asli dengan mengunggah minimal 3 berkas `.share` valid | Pemegang Kunci (Kuorum $\ge 3$) |
| F-05 | Memverifikasi *Authentication Tag* (128-bit) dan kecocokan digest SHA-256 secara *constant-time* serta menampilkannya pada *Integrity Monitor* | Sistem |
| F-06 | Mensimulasikan manipulasi 1 byte pada `.enc` (khusus mode `development`) untuk mendemonstrasikan penolakan `InvalidTag` dan memulihkan kembali byte tersebut | Pengguna / Penguji |

#### Kebutuhan Non-Fungsional
- **Keamanan (*Zero-Key-at-Rest*):** Kunci AES dibuat di buffer `bytearray` dan ditimpa nol (`_zeroize`) segera setelah pembagian *share* maupun rekonstruksi kunci selesai.
- **Validasi Input & Anti-DoS:** Unggahan dibaca per *chunk* 1 MB dengan batas total 50 MB; nama file disanitasi; ekstensi diverifikasi menggunakan *magic bytes*; `doc_id` divalidasi sebagai UUID; permintaan dibatasi oleh *sliding-window rate limiter* dan *concurrency limiter*.
- **Header Keamanan Web:** Mengaktifkan `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, dan `Content-Security-Policy`.

### 3.2 Arsitektur Sistem
Sistem menerapkan arsitektur *client-server* 3 lapis:
1. **Lapisan Presentasi (React + Vite):** Menangani unggah *drag-and-drop*, pengunduhan 5 berkas `.share` (JSON), penghitung kuorum, dan panel *Integrity Monitor*.
2. **Lapisan Aplikasi & Kriptografi (FastAPI):** Menerima berkas, memvalidasi *magic bytes*, menjalankan enkripsi AES-256-GCM dengan *Associated Data* (`doc_id:filename`), memecah kunci via Shamir 3-of-5 di $\text{GF}(2^8)$, menghapus buffer kunci dari RAM, lalu mengembalikan 5 *share* ke browser.
3. **Lapisan Penyimpanan:** Berkas `.enc` disimpan di disk lokal (`backend/storage/ciphertext/<doc_id>.enc` dengan izin `0600`), sedangkan metadata (`doc_id`, `original_filename`, `file_size`, `ciphertext_size`, `nonce_hex`, `auth_tag_hex`, `sha256_original`, `threshold_k=3`, `total_n=5`) disimpan di SQLite (`amanah_metadata.db`) atau PostgreSQL.

```
[Browser / React UI]
   │  1. Upload dokumen (<= 50 MB)
   ▼
[FastAPI + Security Middleware] ──► Validasi magic bytes & ukuran
   │
   ├─► [Crypto Engine: AES-256-GCM] ──► Hasilkan Ciphertext + Nonce (12B) + Tag (16B) + SHA-256
   ├─► [Crypto Engine: Shamir 3-of-5] ──► Pecah Kunci 32B ──► Zeroize kunci dari RAM
   ├─► [Disk Storage (.enc)] ◄── Simpan ciphertext murni (0B overhead)
   └─► [SQLite / PostgreSQL] ◄── Simpan metadata (tanpa kunci)
   │
   ▼  2. Kembalikan 5 berkas .share ke pengguna (untuk didistribusikan)
```

### 3.3 Rancangan Basis Data
Tabel `documents_metadata` pada `backend/app/database.py` menyimpan atribut berikut:
- `doc_id` (`TEXT PRIMARY KEY`): UUIDv4 unik dokumen.
- `original_filename`, `mime_type`: Nama berkas yang telah disanitasi dan tipe MIME.
- `file_size`, `ciphertext_size` (`BIGINT`): Ukuran berkas asli dan ukuran berkas `.enc`.
- `ciphertext_path`, `nonce_hex`, `auth_tag_hex`, `sha256_original`: Lokasi berkas terenkripsi serta metadata integritas.
- `threshold_k` (`INTEGER DEFAULT 3`), `total_n` (`INTEGER DEFAULT 5`), `created_at` (`TEXT`).

### 3.4 Rancangan Antarmuka
Antarmuka terbagi menjadi tiga area utama dalam satu halaman kerja terpadu:
1. **Panel 01 — Lindungi Dokumen:** Area unggah *drag-and-drop*, tombol enkripsi, serta daftar 5 *share* dengan pilihan label pemegang (*Ketua*, *Anggota 1*, *Anggota 2*, *Cadangan Luring*, *Brankas*) dan tombol unduh per *share*.
2. **Panel 02 — Pulihkan Dokumen:** Pemilih dokumen dari vault, daftar dokumen tersimpan, unggah banyak berkas `.share`, indikator kuorum (`0 / 3` hingga siap pulih), tombol **Verifikasi & pulihkan**, dan tombol **Simulasi Tampering 1 Byte (.enc)**.
3. **Panel Integrity Monitor:** Menampilkan *Nonce 96-bit*, *Auth Tag 128-bit*, *SHA-256 Asli*, *SHA-256 Hasil Pemulihan*, serta status verifikasi (`MENUNGGU VERIFIKASI`, `INTEGRITAS TERVERIFIKASI`, atau `TAMPERING TERDETEKSI`).

---

## BAB IV
## HASIL IMPLEMENTASI, PENGUJIAN, DAN EVALUASI

### 4.1 Hasil Implementasi
Aplikasi AMANAH Vault berhasil diimplementasikan secara penuh dan dapat dijalankan dalam satu perintah melalui skrip `run.sh` (Linux/Mac) atau `run.bat` (Windows), yang mengaktifkan backend FastAPI pada `http://127.0.0.1:8000` dan frontend React/Vite pada `http://localhost:5173`. Pada mode `production`, backend mewajibkan `AMANAH_API_TOKEN` minimal 32 karakter ASCII, `ENABLE_HSTS=true`, dan `ALLOWED_ORIGINS` berbasis HTTPS.

### 4.2 Pengujian Otomatis Fungsional & Keamanan Web (11 Skenario)
Pengujian otomatis pada `backend/tests/test_amanah_vault.py` dijalankan menggunakan `python -m unittest discover -s tests -v` dan seluruh **11 pengujian lulus dalam 0,711 detik**:

| Kode Uji | Aspek yang Diuji | Hasil yang Diharapkan | Status |
|---|---|---|---|
| `UJI-01, 05, 08` | Enkripsi & pemulihan lintas 6 format (`.pdf`, `.docx`, `.xlsx`, `.txt`, `.jpg`, `.png`) + verifikasi SHA-256 | `file_size == ciphertext_size`, 5 *share* terbentuk, SHA-256 cocok 100% | **Berhasil** |
| `UJI-02` | Variasi jumlah *share* 1 s.d. 5 (`C(5,1)` s.d. `C(5,5)`) | Kombinasi 1 & 2 *share* ditolak (`ValueError`); 3, 4, 5 *share* berhasil | **Berhasil** |
| `UJI-03` | Modifikasi 1 byte pada berkas `.enc` (*ciphertext tampering*) | Dekripsi ditolak HTTP `422` dengan pesan `InvalidTag` | **Berhasil** |
| `UJI-04` | Modifikasi *Authentication Tag* pada metadata DB | Dekripsi ditolak HTTP `422` | **Berhasil** |
| `UJI-09` | Duplikasi *share* dan korupsi checksum *share* | Ditolak HTTP `400` | **Berhasil** |
| `WEB-SEC-01` | Header keamanan OWASP & `Cache-Control: no-store` | Seluruh header keamanan aktif di respons API | **Berhasil** |
| `WEB-SEC-02` | *Magic-byte spoofing* (skrip HTML menyamar sebagai `.pdf`) | Ditolak HTTP `400` oleh validator *magic bytes* | **Berhasil** |
| `WEB-SEC-03` | *Path traversal* pada `doc_id` & sanitasi nama berkas | `../../etc/passwd` ditolak `400`; karakter berbahaya dibersihkan | **Berhasil** |
| `WEB-SEC-04` | Manipulasi digest SHA-256 metadata di DB | Plaintext tidak pernah dikembalikan (HTTP `422`) | **Berhasil** |
| `WEB-SEC-05` | Autentikasi `AMANAH_API_TOKEN` | Tanpa token ditolak `401`, dengan token valid diterima `200` | **Berhasil** |
| `WEB-SEC-06` | Pembatasan ukuran *chunked request body* | Request melebihi batas ditolak HTTP `413` | **Berhasil** |

### 4.3 Pengujian & Evaluasi 10 Payload Nyata (`dataset_uji_10_payload/`, `1 KB` s.d. `49 MB`)
Pengujian end-to-end menggunakan skrip `backend/tests/evaluasi_10_payload.py` terhadap seluruh 10 berkas pada `dataset_uji_10_payload/` (data tersimpan pada `backend/tests/hasil_evaluasi_10_payload.csv` dan grafik pada `backend/tests/grafik_evaluasi_10_payload.svg`) menghasilkan data berikut:

| No | Berkas Uji | Ukuran Asli (Byte) | Overhead `.enc` + Meta | SHA-256 Match (Lossless) | AES Enc (ms) | AES Dec (ms) | API Enc (ms) | API Rec (ms) | Shamir Split / Combine (ms) | Peak RAM (MB) | Kunci Valid (16/16) & `<3` Ditolak (15/15) | Tamper 1-bit (`InvalidTag`) |
|---:|---|---:|---:|:---:|---:|---:|---:|---:|---:|---:|:---:|:---:|
| 1 | `01_payload_1KB.txt` | 1.024 | 0 B + 28 B | ✅ Sama | 1,311 | 0,214 | 39,881 | 6,670 | 0,111 / 0,028 | 0,01 | ✅ 16/16 & 15/15 | ✅ 422 |
| 2 | `02_payload_10KB.txt` | 10.240 | 0 B + 28 B | ✅ Sama | 0,476 | 0,203 | 12,086 | 4,272 | 0,099 / 0,026 | 0,03 | ✅ 16/16 & 15/15 | ✅ 422 |
| 3 | `03_payload_50KB.docx` | 51.132 | 0 B + 28 B | ✅ Sama | 0,578 | 0,206 | 12,353 | 4,730 | 0,098 / 0,026 | 0,15 | ✅ 16/16 & 15/15 | ✅ 422 |
| 4 | `04_payload_100KB.pdf` | 102.371 | 0 B + 28 B | ✅ Sama | 0,767 | 0,243 | 12,553 | 4,673 | 0,096 / 0,026 | 0,29 | ✅ 16/16 & 15/15 | ✅ 422 |
| 5 | `05_payload_500KB.xlsx` | 511.932 | 0 B + 28 B | ✅ Sama | 1,945 | 0,615 | 15,195 | 6,215 | 0,099 / 0,027 | 1,47 | ✅ 16/16 & 15/15 | ✅ 422 |
| 6 | `06_payload_1MB.jpg` | 1.048.576 | 0 B + 28 B | ✅ Sama | 3,663 | 1,199 | 17,383 | 8,135 | 0,116 / 0,039 | 3,00 | ✅ 16/16 & 15/15 | ✅ 422 |
| 7 | `07_payload_2MB.png` | 2.097.152 | 0 B + 28 B | ✅ Sama | 8,301 | 1,635 | 24,931 | 11,096 | 0,111 / 0,028 | 6,00 | ✅ 16/16 & 15/15 | ✅ 422 |
| 8 | `08_payload_10MB.pdf` | 10.485.735 | 0 B + 28 B | ✅ Sama | 53,450 | 11,918 | 177,079 | 56,395 | 0,128 / 0,035 | 30,00 | ✅ 16/16 & 15/15 | ✅ 422 |
| 9 | `09_payload_25MB.docx` | 26.214.332 | 0 B + 28 B | ✅ Sama | 110,083 | 32,760 | 445,402 | 89,839 | 0,156 / 0,042 | 75,00 | ✅ 16/16 & 15/15 | ✅ 422 |
| 10 | `10_payload_49MB.pdf` | 51.380.199 | 0 B + 28 B | ✅ Sama | 210,350 | 67,507 | 2152,115 | 254,752 | 0,145 / 0,040 | 147,00 | ✅ 16/16 & 15/15 | ✅ 422 |

*Grafik kinerja per payload tersedia pada berkas `backend/tests/grafik_evaluasi_10_payload.svg`.*

Selain itu, pengujian *benchmark* 100 iterasi pada `backend/tests/benchmark_uji_06_07.py` mencatat rata-rata waktu operasi Shamir 3-of-5 sebesar **0,103 ms** (*split*) dan **0,025 ms** (*combine*).

### 4.4 Verifikasi Uji Manual di Browser (`Dokumentasi/` & `HasilUji/`)
Pengujian manual end-to-end melalui antarmuka web (`http://localhost:5173`) juga dilakukan pada berkas `01_payload_1KB.txt` dan `06_payload_1MB.jpg`, dengan berkas `.share` disimpan di `uji/txt/` dan `uji/png/`, berkas hasil dekripsi di `HasilUji/`, serta 6 tangkapan layar bukti di `Dokumentasi/`:
1. **Enkripsi & Pembuatan 5 Share (`01_payload_1KB.txt`):** Berhasil membuat 5 berkas `.share` untuk masing-masing pemegang (*Ketua*, *Anggota 1*, *Anggota 2*, *Cadangan Luring*, *Brankas*).
2. **Penolakan Kuorum `< 3` Share:** Pengujian pemulihan dengan 2 `.share` langsung ditolak sistem dengan pesan *"Minimal 3 share valid diperlukan untuk memulihkan dokumen (diterima 2)"*.
3. **Simulasi Tampering 1 Byte (`InvalidTag`):** Pengubahan 1 bit pada berkas `.enc` langsung ditolak oleh AES-256-GCM (`InvalidTag`) dengan status *Integrity Monitor* berwarna merah (**TAMPERING TERDETEKSI**), serta sistem juga menolak pemakaian `.share` dari dokumen lain (*"Share #2 tidak sesuai dengan ID dokumen sasaran"*).
4. **Verifikasi SHA-256 Berkas Asli vs Hasil Pemulihan (`HasilUji/`):**
   - `01_payload_1KB.txt` (asli vs `HasilUji/01_payload_1KB.txt`): `f3e4b0a1457419ad531feda90e8ff8815fe6475d01c7a36bcd6eb82757d95535` (**identik 100%**).
   - `06_payload_1MB.jpg` (asli vs `HasilUji/06_payload_1MB.jpg`): `06a1d2db7db9437ea234eb89c754da49bccb9d0598626c3c2c6befe4d36e8397` (**identik 100%**, ukuran tepat `1.048.576 byte`, selisih `0 B`, waktu enkripsi UI `335,13 ms`, dan tampilan visual berdampingan identik tanpa distorsi).

### 4.5 Pembahasan Kualitas Hasil
1. **Keutuhan 100% (*Lossless*):** Seluruh 10 berkas uji nyata (`1.024 byte` hingga `51.380.199 byte`) menghasilkan nilai hash **SHA-256 yang identik 100%** antara dokumen asli sebelum enkripsi dan dokumen hasil dekripsi, serta lolos perbandingan byte-per-byte dan pemeriksaan visual langsung.
2. **Overhead Ukuran Berkas:** Karena AES-256-GCM beroperasi dalam mode *stream* berbasis *counter* (CTR + GHASH), ukuran berkas `.enc` sama persis dengan berkas asli (**0 byte *overhead***). Tambahan ruang penyimpanan hanya berupa metadata kriptografis tetap sebesar **28 byte** (12 byte *nonce* + 16 byte *authentication tag*) di basis data.
3. **Tren Waktu Proses & Efisiensi Memori:**
   - Waktu enkripsi dan dekripsi AES-256-GCM meningkat secara **linear** seiring membesarnya ukuran berkas (dari `0,476–1,311 ms` pada puluhan KB menjadi `210,350 ms` enkripsi dan `67,507 ms` dekripsi pada berkas `49 MB` / `51.380.199 byte`). Waktu API end-to-end lebih tinggi (`2,15 detik` enkripsi dan `0,25 detik` dekripsi untuk `49 MB`) karena mencakup pembacaan *chunk* HTTP, penulisan berkas `.enc` ke disk, dan pencatatan SQLite.
   - Waktu *split* dan *combine* Shamir 3-of-5 tetap **konstan di bawah 0,2 ms** (`0,096–0,156 ms` untuk *split* dan `0,026–0,042 ms` untuk *combine*) untuk seluruh ukuran berkas, karena algoritma Shamir hanya memproses kunci AES 32-byte, bukan isi berkas.
   - Penggunaan memori puncak (*peak RAM*) proporsional terhadap ukuran berkas (maksimum `147,00 MB` untuk *payload* `49 MB`).
4. **Deteksi Manipulasi & Pengembalian Seluruh Kunci:**
   - Pada seluruh 10 *payload*, ke-**16 kombinasi kuorum valid** ($C(5,3) + C(5,4) + C(5,5)$) berhasil merekonstruksi kunci 256-bit secara tepat, sedangkan seluruh **15 kombinasi di bawah kuorum** ($C(5,1) + C(5,2)$) ditolak oleh sistem.
   - Pembalikan **1 bit** pada berkas `.enc` selalu langsung terdeteksi dan ditolak oleh AES-256-GCM (`InvalidTag`, HTTP `422`), sehingga data hasil manipulasi tidak pernah didekripsi menjadi *plaintext*.
5. **Keterbatasan Sistem:** Pada implementasi saat ini, berkas diproses di memori server saat enkripsi/dekripsi sehingga dibatasi maksimum 50 MB, dan otentikasi produksi masih menggunakan satu API token bersama (*shared token*), bukan akun per pengguna.

---

## BAB V
## KESIMPULAN

1. Aplikasi **AMANAH Vault** berhasil dirancang dan dibangun dengan menggabungkan **AES-256-GCM** dan **Shamir Secret Sharing (3-of-5)** pada arsitektur React, FastAPI, dan SQLite/PostgreSQL tanpa menyimpan kunci dekripsi di server maupun basis data.
2. Pengujian otomatis keamanan web (11 kasus uji), pengujian manual di browser (`Dokumentasi/` & `HasilUji/`), serta evaluasi **10 *payload* nyata berukuran berbeda (`1 KB` s.d. `49 MB`)** membuktikan bahwa sistem bersifat **100% *lossless*** (SHA-256 cocok dan identik byte-per-byte), memiliki **0 byte *overhead*** pada `.enc` (+ 28 byte metadata tetap), serta selalu menolak pemulihan di bawah 3 *share* maupun *ciphertext* yang dimodifikasi 1 bit (`InvalidTag`).
3. Kinerja enkripsi/dekripsi meningkat secara **linear** terhadap ukuran berkas (maksimum `210,350 ms` enkripsi / `67,507 ms` dekripsi di `49 MB`), sedangkan operasi *split* dan *combine* Shamir berjalan **konstan di bawah 0,2 ms** sehingga efisien untuk melindungi berbagai jenis dokumen dan citra digital.

---

## DAFTAR PUSTAKA

- Dworkin, M. (2007). *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC* (NIST Special Publication 800-38D). National Institute of Standards and Technology.
- OWASP Foundation. (2023). *OWASP Top 10 & API Security Top 10*. Diakses pada 25 November 2026 dari https://owasp.org
- Shamir, A. (1979). How to share a secret. *Communications of the ACM*, 22(11), 612–613.
- Python Cryptographic Authority. *pyca/cryptography — Authenticated Encryption (AESGCM)*. Diakses pada 25 November 2026 dari https://cryptography.io
