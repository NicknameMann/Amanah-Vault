# AMANAH Vault — Sistem Perlindungan & Pemulihan Dokumen Digital

Proyek kriptografi terapan berbasis **AES-256-GCM** dan **Shamir Secret Sharing (Threshold 3-of-5)** menggunakan arsitektur **React + Python FastAPI + SQLite**. PostgreSQL juga dapat dipilih menggunakan `DATABASE_URL`.

## Cara Cepat (1 Perintah)
- **Linux / Mac:**
  ```bash
  ./run.sh
  ```
- **Windows:**
  ```bat
  run.bat
  ```
Skrip otomatis menyiapkan `venv` + dependensi jika belum ada, lalu menjalankan Backend (`http://127.0.0.1:8000`) dan Frontend (`http://localhost:5173`) sekaligus.

## Menjalankan Backend (Python + FastAPI)
```bash
cd backend
python -m venv venv
# Windows: venv\Scripts\activate | Linux/Mac: source venv/bin/activate
pip install -r requirements.txt
ENVIRONMENT=development uvicorn app.main:app --reload --port 8000
```
Secara bawaan metadata disimpan di `backend/storage/amanah_metadata.db`. Untuk PostgreSQL, set `DATABASE_URL`, misalnya `postgresql://user:password@localhost:5432/amanah_vault`, dan pastikan dependensi `psycopg[binary]` terpasang. Berkas `.enc` tetap berada pada `AMANAH_STORAGE_DIR`.

### Konfigurasi produksi

Backend default ke `ENVIRONMENT=production` dan menolak start jika autentikasi API, HTTPS/HSTS, atau origin frontend belum ditentukan. Untuk demo lokal, set `ENVIRONMENT=development` secara eksplisit seperti perintah di atas. Buat token acak minimal 32 karakter, simpan sebagai secret environment (jangan commit ke Git), dan pasang TLS di reverse proxy:
```bash
export ENVIRONMENT=production
export AMANAH_API_TOKEN="$(openssl rand -hex 32)"
export ALLOWED_ORIGINS="https://vault.example.org"
export ENABLE_HSTS=true
```
UI meminta token saat pertama kali membuka vault dan hanya menyimpannya di memori tab. Token ini adalah satu kredensial bersama, bukan akun per pengguna; siapa pun yang memegangnya dapat melihat semua metadata dan memakai API. Template reverse proxy TLS, CSP, rate/concurrency limits, dan batas body tersedia di `deploy/nginx-amanah-vault.conf`; sesuaikan domain dan sertifikat sebelum dipakai. Batasi akses jaringan ke backend dan lindungi backup database serta ciphertext. Untuk penggunaan banyak pengguna, tambahkan autentikasi individual dan otorisasi per dokumen/pemegang share.

## Menjalankan Pengujian Otomatis (UJI-01 s.d. UJI-09)
```bash
cd backend
python -m unittest discover -s tests -v
```

Benchmark UJI-06 (enkripsi/dekripsi 100 KB, 1 MB, 10 MB, 50 MB) dan UJI-07 (split/combine 100 iterasi) menghasilkan CSV untuk lampiran:
```bash
cd backend
python tests/benchmark_uji_06_07.py
```
Hasil bawaan ditulis ke `backend/tests/hasil_benchmark_uji_06_07.csv`. Pada mode `ENVIRONMENT=development`, tombol demo UI mengubah satu byte ciphertext, memeriksa penolakan AES-GCM, lalu mengembalikan byte tersebut agar dokumen tetap dapat dipulihkan.

## Menjalankan Frontend (React + Vite)
```bash
cd frontend
npm install
npm run dev
```
Buka `http://localhost:5173` di browser.
