# AegisWeb Control Center (`WebSkill`)

Aplikasi pusat kendali keamanan siber, monitoring error/downtime, deteksi pencurian database, serta manajemen infrastruktur web (**Docker, Nginx, Nginx Proxy Manager, Node.js/npm, Django, PostgreSQL, dan Redis**).

## Fitur Utama

1. **Monitoring Website, Error & Ketersediaan**
   - Pemantauan HTTP/HTTPS berkala (status code 2xx/4xx/5xx, latensi, timeout, SSL/TLS expiry countdown, serta audit Security Headers).
   - Analisis log akses & error **Nginx & Nginx Proxy Manager (NPM)** untuk mendeteksi 502 Bad Gateway, 504 Timeout, dan lonjakan error 5xx.
2. **Deteksi Serangan & Akses Mencurigakan**
   - Deteksi otomatis pola **SQL Injection**, **XSS**, **Path Traversal / LFI**, **Command Injection**, pemindaian file rahasia (`.env`, `.git`, `.sqlite`, `.sql`), **Brute Force Login / SSH**, dan bot scanner (`sqlmap`, `nuclei`, `nikto`).
3. **Deteksi Pencurian Database & Kontrol Database**
   - Deteksi port database terbuka ke publik (`0.0.0.0:5432` PostgreSQL, `0.0.0.0:6379` Redis tanpa `requirepass`).
   - Inspeksi `pg_stat_activity` real-time untuk menangkap `COPY ... TO PROGRAM`, `pg_dump` dari IP asing, atau lonjakan pembacaan baris massal (`tup_returned`).
   - Audit `pg_roles` (superuser berlebih) dan `pg_hba_file_rules` (`trust` auth).
   - Kontrol langsung: Putus sesi PID berbahaya (`pg_terminate_backend`), kunci/buka role (`ALTER ROLE ... NOLOGIN`), Read-Only SQL Inspector, serta buat & verifikasi integritas backup `pg_dump` gzip + **SHA-256**.
4. **Kontrol Docker, npm/Django & Host Server**
   - Integrasi langsung ke Docker Engine Unix socket (atau remote SSH) untuk start/stop/restart container, melihat log, audit postur keamanan container (`privileged`, `docker.sock` mount, port `0.0.0.0`), dan masking variabel rahasia `.env`.
   - Pemindaian aplikasi `package.json` / `npm audit` dan konfigurasi Django (`DEBUG = True`, `ALLOWED_HOSTS = ['*']`, permission `.env`).
   - Metrik host CPU/RAM/Disk, port terbuka (`ss -tuln`), UFW firewall, Fail2Ban, dan SSH `auth.log`.
5. **Informasi Rinci & Remediasi Manual + Otomatis**
   - Setiap temuan menampilkan dampak keamanan, bukti teknis mentah, langkah perbaikan manual yang dapat disalin, serta tombol **Atasi Otomatis** (dengan mode **Dry-Run**, **Step-Up 2FA/Password**, dan mesin **Playbook Auto-Remediasi**).

## Pola Keamanan Siber Internal

- Hashing password `scrypt` + perbandingan `timingSafeEqual`
- Autentikasi 2FA **TOTP (RFC 6238)** opsional + Step-Up Re-authentication untuk aksi kritikal
- Cookie sesi `HttpOnly`, `SameSite=Lax`, `__Host-` prefix pada HTTPS, token disimpan sebagai hash SHA-256
- Proteksi CSRF (`X-CSRF-Token` HMAC) + **Fetch Metadata** (`Sec-Fetch-Site`) + Rate limiting brute-force
- Enkripsi kredensial DB/SSH **AES-256-GCM** saat disimpan
- **Audit Log berantai SHA-256 (Tamper-Evident)** dengan fitur verifikasi integritas
- **Strict CSP** per-request nonce + `require-trusted-types-for 'script'` + DOM rendering aman tanpa `innerHTML`
- Eksekusi sistem memakai `execFile` (`shell: false`) dengan validasi allowlist ketat

## Jalankan di PC ini

```bash
chmod +x deploy.sh
./deploy.sh --local
```

Perintah ini memasang dependensi bila belum ada, membuat `.env`, kunci enkripsi dan password PostgreSQL, menyalakan PostgreSQL lewat Docker, lalu menjalankan aplikasi langsung di PC. Perintah ini tidak commit atau push. Buka **http://127.0.0.1:8443** dan buat akun Admin awal. Log ada di `logs/deploy-local.log`. Jalankan ulang perintah yang sama untuk menerapkan kode terbaru; dashboard akan terputus sebentar saat proses Node dimulai ulang. Hentikan dengan `kill "$(cat data/aegisweb-local.pid)"`.

Mode lokal menjalankan Node.js langsung pada PC, sehingga metrik host dan perintah lokal memakai lingkungan PC tersebut. Perintah sistem tetap memerlukan program dan izin OS yang sesuai; misalnya UFW hanya tersedia di Linux dan perubahan firewall yang memerlukan hak administrator akan ditolak bila proses tidak punya izin. Aplikasi tidak menaikkan hak akses secara otomatis.

Data AegisWeb tersimpan di container PostgreSQL `aegisweb-db` pada volume Docker `aegisweb_pg_data`. Port PostgreSQL hanya dibuka di localhost (`55432`); jangan ubah binding menjadi publik. Jika sebelumnya ada `data/aegisweb.sqlite`, `deploy.sh --local` memindahkan tabel dan akun lama ke PostgreSQL lalu mempertahankan berkas SQLite sebagai cadangan. Untuk tes yang memakai database, jalankan `npm test` setelah `deploy.sh --local`.

## Deploy lengkap: commit, push GitHub, lalu Docker server

```bash
cp .deploy.env.example .deploy.env
# Ubah DEPLOY_SSH_TARGET dan DEPLOY_REMOTE_DIR di .deploy.env
./deploy.sh
```

Sebelum menjalankan, siapkan remote GitHub bernama `origin`, branch yang akan dipakai, SSH key untuk GitHub, dan SSH key tanpa prompt password untuk server. Di server, clone repository ke `DEPLOY_REMOTE_DIR` dan pastikan Docker Compose tersedia. Perintah utama akan menguji SSH, menarik perubahan GitHub yang bisa di-fast-forward ke PC ini, membuat commit untuk perubahan lokal, push branch ke GitHub, lalu meminta server mengambil perubahan dan menjalankan `scripts/deploy-server.sh`. Jika branch lokal dan GitHub sudah bercabang, perintah berhenti agar sinkronisasi dapat diselesaikan dahulu. `.deploy.env` menyimpan alamat server dan tidak ikut dikirim ke Git.

`DEPLOY_SSH_TARGET` dapat berupa alias di `~/.ssh/config`, `user@hostname`, atau `user@IP`; untuk server di luar jaringan lokal, isi dengan IP publik server dan pastikan SSH key serta port SSH dapat diakses dari PC ini. Akses web publik tetap melalui domain/proxy HTTPS yang sudah diarahkan ke server.

Docker server mengikat web ke `127.0.0.1:8443`; teruskan melalui Nginx Proxy Manager dengan HTTPS. Pastikan proxy host sudah diarahkan ke `aegisweb:8443` pada network `production_network`. PostgreSQL AegisWeb berjalan di container terpisah, disimpan pada volume Docker, dan portnya hanya terikat ke localhost. Deploy menghentikan AegisWeb sebentar untuk menyalin SQLite lama secara konsisten, lalu membangun dan menyalakan aplikasi kembali; situs lain di server tidak dihentikan dan aturan firewall tidak diubah. AegisWeb memakai Docker socket agar bisa mengelola container; siapa pun yang berhasil mengambil alih aplikasi berpotensi mengendalikan Docker host. Jaga akses dashboard dan SSH, gunakan HTTPS, dan jangan membuka port 8443 langsung ke internet.

## Dampak dan batas aman saat menangani masalah

- Saat dialog penanganan dibuka, **Coba dulu (Dry-Run)** aktif. Mode ini hanya menampilkan simulasi. Matikan hanya setelah memeriksa target dan dampak.
- Menu **Live Website & Pengunjung** menampilkan pemeriksaan berkala, uptime hasil probe, koneksi Docker/database, access log, dan pengunjung 24 jam terakhir. Pemantauan berjalan selama proses AegisWeb hidup; restart PC/server atau proses akan membuat jeda yang terlihat pada riwayat.
- Pengunjung website lain tercatat dari access log Nginx/NPM pada node yang dapat dibaca AegisWeb. Lokasi negara/kota hanya perkiraan IP. Untuk mengaktifkannya tanpa mengirim IP ke layanan luar, jalankan `./scripts/install-dbip-city.sh` dari server. Script mengunduh DB-IP Lite City MMDB bulanan tanpa akun, memvalidasi file, memasangnya di `data/dbip-city-lite.mmdb`, lalu memuat ulang AegisWeb. Tampilan Live mencantumkan atribusi yang diwajibkan DB-IP. Container AI terpisah tetap berjalan. Akses yang direkam AegisWeb sendiri tetap terlihat walau database lokasi belum dipasang.
- IP, browser, nama halaman, dan waktu adalah data pengunjung. Catatan akses, hasil probe, dan riwayat scan otomatis dihapus setelah 24 jam. Query string URL tidak disimpan agar token/nilai sensitif tidak ikut tercatat.
- Restart container bisa memutus aplikasi dalam container tersebut selama proses mulai ulang. Jangan restart container AegisWeb saat Anda sedang mengandalkan dashboard untuk mengelolanya.
- Blokir IP dapat memutus akses pengguna dari alamat itu. Alamat IP koneksi yang sedang dipakai dan port SSH/dashboard dilindungi otomatis; port 22, 80, dan 443 juga tidak dapat ditutup lewat aksi ini.
- Putus sesi database dapat membatalkan pekerjaan yang sedang berjalan. Mengunci role dapat menghentikan aplikasi yang memakai akun tersebut. Backup besar dapat memakai CPU, disk, dan jaringan.
- Aksi berisiko tinggi meminta password atau kode 2FA lagi. Semua aksi remediasi dicatat di Audit Log. Otomasi playbook nonaktif saat instalasi; jika diaktifkan dalam mode langsung, tindakan berjalan tanpa menunggu persetujuan manusia untuk setiap kejadian.
- AegisWeb tidak dapat membuat PC bergetar secara fisik. Jika getaran muncul, hentikan aksi yang sedang berjalan dan periksa apakah kipas/casing bergetar; hentikan layanan melalui langkah di bagian lokal bila perlu. Beban CPU/disk dari scan, backup, atau restart dapat menaikkan putaran kipas.
- Saat AegisWeb berjalan di Docker, kontrol Docker memakai socket host, tetapi perintah OS seperti UFW di dalam container tidak otomatis mengubah firewall host. Untuk kontrol OS lokal, jalankan `./deploy.sh --local`; untuk host berbeda, tambahkan node SSH di menu pengaturan dan gunakan akun dengan hak minimum yang diperlukan.

## Mengaktifkan 2FA

Masuk sebagai admin, buka **Node, 2FA & Audit Log → Keamanan Akun & 2FA**, lalu pilih **Aktifkan 2FA TOTP**. Masukkan secret Base32 yang ditampilkan ke aplikasi authenticator (misalnya Google Authenticator, Aegis, atau Bitwarden), lalu masukkan kode 6 digit untuk memverifikasi. Setelah aktif, kode authenticator dibutuhkan saat login dan untuk mengonfirmasi aksi berisiko. Simpan aplikasi authenticator dengan aman; jika perangkat hilang, admin lain perlu menonaktifkan 2FA akun tersebut.

## Pemantauan Website Otomatis dan Manual

Website dapat ditambahkan lewat formulir **Tambah & Pantau Website Baru**. Website yang dikelola Nginx Proxy Manager juga ditemukan otomatis saat pemindaian AegisWeb berjalan; tombol **Auto-Import Website dari NPM** tetap tersedia untuk impor langsung. Discovery membutuhkan database NPM dan/atau log Nginx yang bisa dibaca AegisWeb. Website yang ditambahkan manual atau ditemukan otomatis akan diprobe sesuai jadwal selama AegisWeb berjalan.

## Backup, Restore, dan Penyimpanan

Menu **Database & Anti-Theft** membuat backup PostgreSQL dan memindai file `.backup.gz`, `.backup`, `.dump`, `.sql.gz`, dan `.sql` di `BACKUP_ROOT`. File dapat diverifikasi, disalin, dipindahkan, atau direstore ke target PostgreSQL. Salin/pindah memakai lokasi relatif di dalam `BACKUP_ROOT`; untuk disk lain/NAS, mount penyimpanan tersebut di bawah lokasi ini dan pastikan terlihat di container AegisWeb. Restore hanya untuk admin, meminta password/2FA, memverifikasi file, dan membuat backup keselamatan target lebih dulu. Restore tetap menimpa objek dalam database tujuan; pilih target dan nama database dengan teliti.

## Penempatan AegisWeb

Di instalasi ini AegisWeb berjalan sebagai container terpisah, pada Docker host dan network produksi yang sama dengan NPM/website agar bisa memantau container dan log. Jangan gabungkan AegisWeb ke dalam container website. Untuk keamanan lebih tinggi, jalankan AegisWeb di host administrasi terpisah dan hubungkan ke server melalui SSH dengan akun minimum yang diperlukan. Akses Docker socket dari container memberi kendali luas atas Docker host.
# WebSkill
