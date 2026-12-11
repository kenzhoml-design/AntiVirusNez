# LinkSentry — Website Pemeriksa Keamanan URL

Aplikasi web berbahasa Indonesia untuk memeriksa reputasi sebuah URL menggunakan **VirusTotal API v3**.

## Hal penting tentang source code

- File di folder `public/` (`index.html`, `styles.css`, `app.js`) memang dikirim ke browser. Pengunjung selalu dapat melihat kode frontend melalui fitur View Source/Inspect. Minify atau obfuscate hanya mempersulit pembacaan, bukan menyembunyikannya.
- `server.js`, `.env`, dan API key **tidak** disajikan ke browser. Server hanya menyajikan isi folder `public/`.
- API key hanya diletakkan di `.env` (atau environment variable di layanan hosting), jangan pernah menaruhnya di HTML, CSS, atau JavaScript frontend.
- Jangan mengunggah `.env` ke GitHub atau membagikan API key.

## Fitur

- UI responsif untuk ponsel dan desktop.
- Pemeriksaan URL menggunakan VirusTotal API v3.
- Tampilan status `clean`, `suspicious`, `malicious`, atau masih diproses.
- Ringkasan jumlah mesin dengan kategori malicious, suspicious, harmless, dan undetected.
- Daftar mesin yang memberikan deteksi.
- Persetujuan privasi sebelum URL dikirim.
- Validasi URL HTTP/HTTPS dan penolakan hostname/IP lokal.
- API key hanya digunakan di backend.
- Header keamanan dasar, batas ukuran body, timeout upstream, pembatasan kuota global, serta pembatasan permintaan per alamat klien.

## Persyaratan

- Node.js 18 atau lebih baru.
- API key VirusTotal yang sah.
- Hosting yang dapat menjalankan aplikasi Node.js untuk deployment internet. Static hosting seperti GitHub Pages saja tidak cukup karena tidak dapat menjalankan `server.js` dan menyimpan API key secara rahasia.

## Menjalankan di komputer sendiri

1. Ekstrak ZIP proyek.
2. Buat file `.env` dengan menyalin `.env.example`.
3. Isi `.env` seperti berikut:

   ```env
   VT_API_KEY=API_KEY_VIRUSTOTAL_KAMU
   PORT=3000
   ```

4. Buka terminal di folder proyek lalu jalankan:

   ```bash
   npm start
   ```

5. Buka `http://localhost:3000` di browser.

Tidak perlu `npm install`; aplikasi menggunakan modul bawaan Node.js.

## Deployment ke hosting Node.js

1. Upload folder proyek ke layanan hosting yang mendukung Node.js.
2. Atur environment variable `VT_API_KEY` pada dashboard hosting. Jangan masukkan API key ke source frontend.
3. Atur perintah start menjadi `npm start`.
4. Aktifkan HTTPS pada domain publik.
5. Pastikan file `.env` tidak ikut dipublikasikan atau dimasukkan ke repositori.

Pembatasan per klien saat ini disimpan di memori proses. Jika aplikasi dijalankan dengan beberapa instance/server, gunakan penyimpanan rate-limit bersama seperti Redis. Di balik reverse proxy, konfigurasi alamat IP klien perlu ditangani dengan benar oleh operator hosting; jangan begitu saja mempercayai header `X-Forwarded-For` dari pengunjung.

## Batasan dan privasi VirusTotal

- Setiap URL yang dikirim ke VirusTotal dapat masuk ke dataset VirusTotal dan tersedia bagi komunitas/pelanggan tertentu. Jangan kirim URL privat, tautan reset password, token, URL internal, atau tautan berisi informasi rahasia.
- VirusTotal Public API dibatasi 4 permintaan per menit dan 500 permintaan per hari serta tidak boleh digunakan pada produk/layanan komersial atau alur kerja bisnis. Gunakan hanya untuk penggunaan yang sesuai ketentuan VirusTotal. Untuk layanan publik/komersial, minta akses/kontrak yang sesuai dari penyedia.
- Website membatasi panggilan API secara lokal agar kuota tidak cepat habis. Kuota layanan penyedia tetap berlaku.
- “0 deteksi” tidak membuktikan suatu situs 100% aman. Angka deteksi adalah jumlah mesin yang memberikan verdict, bukan jumlah file/virus yang ada di website.
- Aplikasi ini mengirim URL ke VirusTotal; server aplikasi ini tidak membuka atau mengunjungi URL yang dimasukkan.

## Struktur folder

```text
linksentry/
├── .env.example
├── .gitignore
├── package.json
├── README.md
├── server.js          # Backend; tidak dikirim ke browser
└── public/            # Frontend; terlihat oleh browser
    ├── index.html
    ├── styles.css
    └── app.js
```

## Dokumentasi resmi

- [VirusTotal API v3 — Scan URL](https://docs.virustotal.com/reference/scan-url)
- [VirusTotal API v3 — Get analysis](https://docs.virustotal.com/reference/analysis)
- [Public vs Premium API](https://docs.virustotal.com/reference/public-vs-premium-api)
- [VirusTotal — API overview](https://docs.virustotal.com/docs/api-overview)
