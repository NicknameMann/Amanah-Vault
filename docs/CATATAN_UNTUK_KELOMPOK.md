# Catatan Penjelasan Proyek untuk Anggota Kelompok — AMANAH Vault

*(Dokumen ini khusus untuk membantu anggota kelompok memahami proyek sebelum presentasi atau demo. Jangan digabungkan ke laporan utama.)*

---

## 1. Proyek Ini Sebenarnya Bikin Apa?
Nama aplikasinya **AMANAH Vault** — aplikasi web untuk **mengamankan dokumen penting** (PDF, Word, Excel, TXT, JPG, PNG, maks. 50 MB) supaya:
1. Isi dokumen **dienkripsi** sehingga tidak bisa dibaca orang lain meskipun file-nya dicuri dari server.
2. Kuncinya **tidak disimpan di server/database**, melainkan **dipecah menjadi 5 bagian (`.share`)** untuk dipegang oleh 5 orang berbeda (misalnya: *Ketua, Anggota 1, Anggota 2, Cadangan Luring, Brankas*).
3. Untuk membuka kembali dokumennya, **minimal harus ada 3 dari 5 `.share`** yang dikumpulkan (*threshold 3-of-5*). Kalau cuma ada 1 atau 2 `.share`, dokumen **mustahil dibuka**.
4. Kalau file terenkripsi (`.enc`) diubah isinya **walau cuma 1 bit/1 huruf** oleh peretas, sistem langsung menolak membuka dan memunculkan peringatan `InvalidTag`.

**Analogi gampang:**
Bayangkan dokumen dimasukkan ke brankas baja (**AES-256-GCM**). Kunci brankasnya tidak disimpan di kantor, tapi dipecah secara matematis menjadi 5 kartu kunci (**Shamir Secret Sharing 3-of-5**). Brankas baru bisa terbuka kalau minimal 3 pemegang kartu datang bersama-sama.

---

## 2. Dua Algoritma Utama yang Dipakai
1. **AES-256-GCM (untuk mengenkripsi isi file):**
   - Panjang kunci: 256-bit (32 byte).
   - Kelebihan GCM: sekaligus **mengacak isi file** (*confidentiality*) dan memberi **segel keaslian** (*Authentication Tag* 128-bit + *Nonce* 96-bit). Jadi kalau file `.enc` diubah 1 bit saja, segelnya langsung rusak (`InvalidTag`).
2. **Shamir Secret Sharing 3-of-5 (untuk memecah kunci AES):**
   - Yang dipecah **bukan isi dokumennya**, melainkan **kunci AES 32-byte**-nya (supaya cepat dan ukuran share-nya kecil, selalu konstan di bawah 0,2 ms).
   - Perhitungannya memakai matematika medan hingga $\text{GF}(2^8)$ (`0x11B`) dan interpolasi Lagrange saat menggabungkan minimal 3 *share*.
   - Setelah kunci dipecah jadi 5 *share*, kunci asli di RAM server **langsung dihapus (ditimpa angka 0 / *zeroize*)**.

---

## 3. Alur Kerja Aplikasi di Web (`http://localhost:5173`)
1. **Tahap 01 — Lindungi Dokumen (Enkripsi):**
   - Pilih / tarik file ke kotak upload → klik **Enkripsi & buat 5 share**.
   - Server membuat file `.enc` di folder `backend/storage/ciphertext/` dan menyimpan metadata (nama file, ukuran, nonce, auth tag, hash SHA-256 asli) di database SQLite.
   - Browser menerima 5 tombol unduh `.share` (bisa diberi label pemegang masing-masing).
2. **Tahap 02 — Pulihkan Dokumen (Dekripsi):**
   - Pilih dokumen dari daftar vault di kanan.
   - Upload **minimal 3 file `.share`** → indikator kuorum berubah hijau (`3 / 3 share minimum`).
   - Klik **Verifikasi & pulihkan** → file asli otomatis terunduh kembali dan panel **Integrity Monitor** di bawah menampilkan bahwa **SHA-256 Asli == SHA-256 Hasil Pemulihan**.
3. **Tahap Demo — Simulasi Tampering 1 Byte:**
   - Klik tombol **Simulasi Tampering 1 Byte (.enc)** di bawah tombol pulihkan.
   - Backend sengaja membalik 1 bit pada file `.enc`, lalu mencoba dekripsi → muncul status merah **`TAMPERING TERDETEKSI`** (`InvalidTag`). Setelah itu sistem otomatis mengembalikan 1 bit tadi supaya file tetap bisa dipakai demo lagi.

---

## 4. Peta File Penting di Proyek (Kalau Ditanya Bagian Kode)
| File / Folder | Fungsinya |
|---|---|
| `run.sh` / `run.bat` | Menjalankan backend & frontend sekaligus dalam 1 perintah |
| `backend/app/crypto_engine.py` | Inti kriptografi: AES-256-GCM, Shamir Split/Combine di $\text{GF}(2^8)$, SHA-256, dan hapus kunci dari RAM |
| `backend/app/main.py` | API FastAPI (`/encrypt`, `/recover`, `/documents`, `/demo/tamper`, `/health`) |
| `backend/app/security.py` | Keamanan web: validasi *magic bytes*, anti *path traversal*, batas 50 MB, *rate limit*, header OWASP |
| `backend/app/database.py` | Pengelola database metadata (SQLite bawaan, bisa ganti ke PostgreSQL lewat `DATABASE_URL`) |
| `frontend/src/App.jsx` | Tampilan utama web React (upload, daftar dokumen, kuorum, *Integrity Monitor*) |
| `backend/tests/test_amanah_vault.py` | 11 pengujian otomatis kriptografi & keamanan web (semua lulus) |
| `backend/tests/evaluasi_10_payload.py` | Pengujian evaluasi 10 file nyata di `dataset_uji_10_payload/` (`1 KB` s.d. `49 MB`) + bikin CSV & grafik SVG |
| `dataset_uji_10_payload/`, `uji/`, `HasilUji/`, `Dokumentasi/` | Dataset 10 file uji, file `.share`, hasil pemulihan manual, dan 6 screenshot bukti uji web |

---

## 5. Cara Menjalankan di Laptop Sendiri
Masuk ke folder `amanah-vault`, lalu jalankan 1 perintah:
- **Linux / Mac:** `./run.sh`
- **Windows:** `run.bat`

Lalu buka browser ke **`http://localhost:5173`**.

*(Untuk menjalankan ulang evaluasi 10 payload: `cd backend && source venv/bin/activate && python tests/evaluasi_10_payload.py`)*

---

## 6. Tanya-Jawab Cepat Jika Ditanya Dosen Saat Presentasi
- **Kenapa tidak pakai PSNR/MSE?**  
  Karena proyek ini adalah **kriptografi** (harus *lossless* 100%, tidak boleh ada 1 bit pun yang berubah setelah dekripsi), bukan steganografi atau kompresi. Jadi kualitasnya diukur dari kesamaan **SHA-256 (100% identik)**, **0 byte *overhead* ciphertext**, **kecepatan linear AES & konstan Shamir**, serta **deteksi manipulasi `InvalidTag`**.
- **Apakah kunci disimpan di database?**  
  **Tidak.** Database hanya menyimpan metadata (`nonce`, `auth_tag`, `sha256_original`, nama file, ukuran). Kunci AES 256-bit langsung dipecah jadi 5 `.share` dan ditimpa nol di RAM.
- **Bagaimana kalau 1 atau 2 `.share` hilang?**  
  Dokumen tetap **bisa dipulihkan** selama masih ada minimal **3 `.share`** yang tersisa. Namun jika yang tersisa kurang dari 3, dokumen tidak dapat dibuka.
- **Bagaimana kalau ada orang mengubah isi file `.enc` di server?**  
  AES-256-GCM langsung mendeteksi ketidakcocokan *Authentication Tag* (`InvalidTag`) dan menolak dekripsi (HTTP `422`), sehingga file korup/palsu tidak akan pernah keluar.
- **Kenapa ukuran `.enc` sama persis dengan ukuran file asli?**  
  Karena AES-GCM mengenkripsi dengan mode *stream* berbasis CTR tanpa *padding* blok. Tambahannya hanya metadata 28 byte (`12 B` nonce + `16 B` tag) yang disimpan terpisah di database.
