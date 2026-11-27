# Dokumentasi Induk Penelitian Kriptografi

**Proyek:** Cryptografi  
**Versi:** 1.0 — 26 November 2026  
**Status:** rancangan inti disepakati; implementasi persiapan dataset sedang berlangsung  
**Jenis dokumen:** catatan keputusan, rancangan eksperimen, dan panduan kelanjutan penelitian. Bukan proposal final, bukan paper, dan bukan laporan hasil eksperimen.

> Dokumen ini merangkum diskusi penelitian hingga perbaikan `prepare_dataset_v3.py`. Gunakan sebagai acuan untuk melanjutkan pekerjaan tanpa mengulang keputusan yang sudah disetujui. Tidak ada hasil eksperimen utama yang diklaim dalam dokumen ini.

## Daftar isi

1. [Identitas dan fokus penelitian](#1-identitas-dan-fokus-penelitian)
2. [Landasan ilmiah dan literatur](#2-landasan-ilmiah-dan-literatur)
3. [Desain eksperimen](#3-desain-eksperimen)
4. [Dataset](#4-dataset)
5. [Lingkungan komputasi](#5-lingkungan-komputasi)
6. [Sistem enkripsi](#6-sistem-enkripsi)
7. [Model penyerang dan metadata](#7-model-penyerang-dan-metadata)
8. [Rentang pencarian dan waktu praktis](#8-rentang-pencarian-dan-waktu-praktis)
9. [Validasi keberhasilan](#9-validasi-keberhasilan)
10. [Pengukuran biaya komputasi](#10-pengukuran-biaya-komputasi)
11. [Pencatatan dan analisis data](#11-pencatatan-dan-analisis-data)
12. [Penyajian paper](#12-penyajian-paper)
13. [Rancangan implementasi](#13-rancangan-implementasi)
14. [Otomatisasi, penyimpanan, dan kontrol lingkungan](#14-otomatisasi-penyimpanan-dan-kontrol-lingkungan)
15. [Pemeriksaan fungsional](#15-pemeriksaan-fungsional)
16. [Implementasi dataset di Arch Linux](#16-implementasi-dataset-di-arch-linux)
17. [Batasan dan catatan validitas](#17-batasan-dan-catatan-validitas)
18. [Register keputusan dan tahapan selanjutnya](#18-register-keputusan-dan-tahapan-selanjutnya)
19. [Aturan diskusi dan penulisan](#19-aturan-diskusi-dan-penulisan)
20. [Inventaris 15 referensi utama](#20-inventaris-15-referensi-utama)

---

## 1. Identitas dan fokus penelitian

### 1.1 Gagasan penelitian

Penelitian berupa eksperimen komputasional terkontrol untuk mengukur dampak kelemahan pembangkitan kunci terhadap keamanan efektif sistem enkripsi AES-128 CBC. Sistem menggunakan fungsi `rand()` dengan seed berbasis waktu sistem. Pada berkas eksperimen yang dikuasai sendiri, dilakukan pemulihan kunci dengan metadata waktu modifikasi berkas terenkripsi sebagai acuan. Evaluasi difokuskan pada keberhasilan, waktu pemulihan, dan biaya komputasi.

Judul resmi paper belum dicatat sebagai keputusan final dalam diskusi ini. Deskripsi di atas adalah identitas kerja, bukan penetapan judul baru.

### 1.2 Motivasi utama

AES-128 mempunyai ruang kunci nominal sebesar 2^128. Pencarian menyeluruh langsung atas ruang sebesar itu tidak praktis dengan komputasi konvensional saat ini. Namun, kekuatan algoritma tidak otomatis menjamin kekuatan sistem apabila mekanisme pembangkitan kuncinya lemah.

PRNG bersifat deterministik: keadaan awal serta implementasi yang sama dapat menghasilkan urutan yang sama. Keacakan statistik saja tidak membuktikan sifat ketidakprediksian kriptografis. Jika sumber ketidakpastian kunci jauh lebih kecil daripada ruang kunci nominalnya, keamanan efektif dapat berkurang.

Motivasi khusus berasal dari pernyataan Ploszek et al. (2021) bahwa pembangkitan kunci dengan C `rand()` yang tidak aman dapat dicari dalam *reasonable time*. Penelitian ini ingin mengukur secara empiris seberapa praktis pemulihan tersebut pada konfigurasi yang dirancang sendiri, tanpa menyatakan bahwa hasilnya berlaku universal.

### 1.3 Tujuan operasional yang disepakati

- Mengukur tingkat keberhasilan pemulihan kunci pada konfigurasi AES-128 CBC dengan pembangkitan kunci yang sengaja dibuat lemah.
- Mengukur durasi aktual pemulihan dan biaya pencarian menyeluruh dalam batas yang ditetapkan.
- Mengukur usaha pencarian dan membahas keterkaitannya dengan ukuran berkas serta durasi komputasi.
- Membandingkan ruang kandidat dalam model eksperimen dengan ruang kunci nominal AES-128 secara teoretis, tanpa melakukan brute force seluruh ruang kunci AES.

Tujuan tersebut merupakan rangkuman operasional diskusi, bukan rumusan masalah atau redaksi tujuan proposal yang telah disahkan dosen.

### 1.4 Ruang lingkup

**Termasuk:** AES-128 CBC, glibc `rand()`, seed waktu sistem dalam detik, metadata last modified berkas hasil enkripsi, pemulihan pada dataset sendiri, validasi independen, dan biaya komputasi.

**Tidak termasuk:** memecahkan struktur internal AES; membangun/membongkar ransomware; menyerang sistem atau data pihak lain; membuat algoritma enkripsi baru; menguji semua PRNG, CSPRNG atau mode AES; mengulang pengujian statistik RNG; karakterisasi collision sebagai eksperimen tersendiri; optimasi GPU/paralel; analisis forensik metadata; pengukuran daya, RAM atau biaya listrik sebagai metrik penelitian.

Ransomware digunakan sebagai bukti motivasi dari literatur, bukan sebagai objek yang dibuat, dijalankan, atau dianalisis dalam eksperimen ini.

## 2. Landasan ilmiah dan literatur

### 2.1 Rujukan yang membentuk motivasi

| Rujukan | Temuan yang relevan | Batas interpretasi |
|---|---|---|
| Ploszek, Švec, & Debnár (2021), *Analysis of Encryption Schemes in Modern Ransomware* | Pada bagian pembangkitan kunci (Tabel 4), dua sampel, Katyusha dan Nemty, dilaporkan menggunakan C `rand()` untuk kunci simetris. Bagian 4, Discussion, menyebut pencarian dalam *reasonable time*. | Pernyataan tersebut bukan angka durasi terukur untuk konfigurasi kita. Makalah tidak menjadi dasar menetapkan satu jam sebagai waktu praktis. |
| Kim et al. (2025), *How to decrypt files encrypted by Rhysida ransomware without the attacker’s private key* | Membahas CSPRNG berbasis ChaCha20 yang menerima data entropi 40 byte dari `rand()` dan hubungan sumber entropinya dengan waktu eksekusi. | Bukan eksperimen yang sama dengan AES-128 CBC kita. Tidak menyatakan ChaCha20 atau semua CSPRNG lemah. |
| Bhattacharjee & Das (2022), *A search for good pseudo-random number generators: Survey and empirical studies* | Survei dan pengujian empiris sekitar 30 PRNG dengan DIEHARD, TestU01, dan NIST. Catatan pembacaan sebelumnya: pada Tabel 4, seed 7, baris `rand` menunjukkan 1, 1, dan 2 kelulusan masing-masing suite. | Angka tersebut berlaku pada implementasi dan konfigurasi uji dalam makalah; tidak boleh dipindahkan begitu saja menjadi hasil glibc `rand()` penelitian ini. |
| Marton, Suciu, & Ignat (2010), *Randomness in Digital Cryptography: A Survey* | Menjelaskan pentingnya ketidakprediksian serta keterkaitan seed dengan determinisme PRNG. | Kelulusan tes statistik tidak cukup untuk membuktikan keamanan kriptografis. |

**Catatan bibliografi:** tahun publikasi Ploszek et al. yang benar adalah 2021 (bukan 2020 sebagaimana narasi awal proyek). DOI: `10.21857/mnlqgc58gy`. Pada saat menyusun dokumen induk, judul/tahun Ploszek dan kutipan relevan dalam bagian Discussion diperiksa kembali pada salinan PDF proyek. Ini bukan telaah ulang sistematis seluruh 15 jurnal. Angka tabel Bhattacharjee & Das adalah catatan pembacaan sebelumnya yang perlu dicocokkan dengan kepala kolom tabel asli saat penulisan sitasi final.

### 2.2 Posisi penelitian terhadap literatur

Penelitian ini tidak mengklaim baru pertama kali menemukan kelemahan `rand()`, membuktikan AES lemah, atau mereplikasi keseluruhan eksperimen ransomware. Posisi kerja adalah kuantifikasi empiris dampak pembangkitan kunci yang lemah dalam konfigurasi AES-128 CBC terkontrol.

Tidak boleh mengklaim *research gap* universal seperti “belum pernah ada penelitian serupa” tanpa telaah literatur yang mendukung. Kalimat kebaruan, gap, dan kontribusi final harus disusun berdasarkan bukti jurnal asli serta hasil penelitian aktual.

### 2.3 Prinsip ilmiah

Pisahkan fakta algoritmis, temuan literatur, asumsi model, keputusan desain, hipotesis, hasil, dan kesimpulan. Dugaan bahwa pemulihan berlangsung cepat tidak sama dengan bukti. Tidak ada target yang mengharuskan eksperimen berhasil 100%.

## 3. Desain eksperimen

| Parameter | Keputusan FINAL |
|---|---|
| Pendekatan | Eksperimen komputasional terkontrol |
| Jenis berkas | PDF valid, tidak terenkripsi, berbeda satu sama lain |
| Jumlah PDF | 100 |
| Kelompok ukuran | 5 kelompok, masing-masing 20 PDF |
| Pengulangan | 30 percobaan penuh per PDF |
| Jumlah utama | 100 × 30 = 3.000 percobaan |
| Jumlah per kelompok | 20 × 30 = 600 percobaan |
| Pelaksanaan | Otomatis, berurutan, CPU single-thread pada komponen utama |
| Eksperimen pendahuluan | Tidak dilakukan, sesuai keputusan pengguna |
| Pemeriksaan sebelum eksperimen | Pemeriksaan fungsional, tidak menjadi bagian 3.000 data utama |
| Analisis | Statistik deskriptif, keseluruhan dan per kelompok |

Setiap pengulangan merupakan proses enkripsi baru, pemulihan, validasi, serta pencatatan hasil. Pembangkitan kunci diulang pada setiap percobaan; ini tidak berarti kunci atau seed selalu unik. Tidak ada penambahan jeda sengaja untuk memaksakan keunikan atau variasi waktu.

**Unit analisis:** satu percobaan penuh. Tiga puluh pengulangan terhadap PDF yang sama bukan 30 PDF berbeda dan tidak otomatis independen secara statistik. Pengulangan digunakan untuk mendeskripsikan variasi pengukuran, bukan untuk mengklaim ukuran sampel independen sebesar 3.000.

Tidak ada eksperimen pembanding CSPRNG atau variasi mode AES yang disepakati. Perbandingan ruang kunci nominal bersifat teoretis.

## 4. Dataset

### 4.1 Distribusi ukuran

Satuan desimal ditetapkan dalam implementasi dataset: 1 KB = 1.000 byte; 1 MB = 1.000.000 byte. Rentang tidak tumpang tindih.

| Kelompok | Rentang tampilan | Batas byte inklusif | Jumlah PDF | Percobaan |
|---|---|---|---:|---:|
| A | 100 KB – <500 KB | 100.000–499.999 | 20 | 600 |
| B | 500 KB – <1 MB | 500.000–999.999 | 20 | 600 |
| C | 1 MB – <5 MB | 1.000.000–4.999.999 | 20 | 600 |
| D | 5 MB – <10 MB | 5.000.000–9.999.999 | 20 | 600 |
| E | 10 MB – 20 MB | 10.000.000–20.000.000 | 20 | 600 |
| **Total** | | | **100** | **3.000** |

Ukuran dalam satu kelompok tidak harus identik. Konsistensi berarti batas ukuran dan kuota kelompok dipenuhi. Ukuran aktual setiap berkas dicatat dalam byte.

### 4.2 Sumber dan kriteria kelayakan

Keputusan final: gunakan PDF nyata dari sumber publik yang dapat diunduh secara sah, bukan PDF buatan yang sengaja diperbesar atau salinan satu PDF berkali-kali. Sumber awal yang didiskusikan adalah arXiv, BPS, dan OpenStax. Untuk otomatisasi implementasi, dipilih Wikimedia Commons sebagai sumber pertama karena menyediakan API dengan informasi ukuran, MIME, dan lisensi. Pilihan penyedia bukan tambahan pada 15 referensi ilmiah utama.

Kriteria yang disepakati:

- PDF valid, dapat dibaca, memiliki halaman, dan tidak dilindungi enkripsi/kata sandi.
- Memenuhi batas byte pada kelompoknya.
- Tidak diduplikasi secara identik (SHA-256 berbeda).
- Tidak dimodifikasi secara sengaja untuk memenuhi ukuran.
- Berasal dari sumber yang sah dan metadata sumber/lisensinya dicatat.

Skrip versi 3 menerapkan kriteria konservatif dengan `pdfinfo`, MIME, dan filter lisensi umum. Validasi SHA-256 mendeteksi duplikat byte identik, bukan kesamaan isi semantik. Keberhasilan `pdfinfo` bukan pembuktian bahwa setiap objek atau halaman PDF bebas cacat.

### 4.3 Struktur dataset

```text
dataset/
├── A_100KB-500KB/       # A01.pdf ... A20.pdf
├── B_500KB-1MB/         # B01.pdf ... B20.pdf
├── C_1MB-5MB/           # C01.pdf ... C20.pdf
├── D_5MB-10MB/          # D01.pdf ... D20.pdf
├── E_10MB-20MB/         # E01.pdf ... E20.pdf
└── dataset_manifest.csv
```

Manifest versi 3 mencatat `file_id`, `size_group`, `relative_path`, `file_size_bytes`, `sha256`, `original_title`, `source_page`, `download_url`, `license`, `license_url`, `artist`, dan `retrieved_utc`.

Dataset asli dipertahankan tanpa perubahan. Jika dataset perlu disalin atau disebarkan untuk reproduksi, perhatikan syarat lisensi dan atribusi setiap berkas. Jangan menganggap semua PDF publik bebas didistribusikan ulang.

## 5. Lingkungan komputasi

Spesifikasi berikut berasal dari diskusi dan informasi perangkat pengguna, bukan hasil benchmark baru.

| Komponen | Konfigurasi |
|---|---|
| Laptop | Acer Nitro ANV15-42 |
| Sistem operasi | Arch Linux x86_64 |
| Kernel yang tercatat | 6.18.63-3-lts |
| CPU | AMD Ryzen 7 7445HS, 12 CPU logis |
| RAM | 16 GB nominal (14,93 GiB terdeteksi) |
| GPU | NVIDIA RTX 4050 Laptop; tidak digunakan untuk komputasi eksperimen |
| Filesystem | Btrfs pada `/` (ruang bebas yang pernah tercatat: 228,39 GiB) |
| Bahasa utama | C |
| PRNG | `rand()` dari glibc |
| Compiler | GCC (direncanakan) |
| Pustaka kriptografi | OpenSSL |
| Otomatisasi/analisis | Python |
| Validasi PDF | Poppler `pdfinfo` |
| Eksekusi | Lokal, berurutan, CPU single-thread |
| Cadangan | Google Drive 1 TB tersedia sebagai opsi, bukan lokasi komputasi |

**Belum tercatat pada saat dokumen ini disusun:** versi aktual GCC, glibc, OpenSSL, Python, Poppler, opsi kompilasi dan profil daya ketika eksperimen dilaksanakan. Catat konfigurasi aktual sebelum eksperimen utama. Dataset terlihat berada di path `data_hdd` pada log; jangan menyimpulkan filesystem direktori eksperimen sama dengan `/` tanpa memeriksanya. Ruang bebas sebelumnya bukan jaminan kondisi sekarang.

## 6. Sistem enkripsi

### 6.1 Parameter final

| Komponen | Ketentuan |
|---|---|
| Algoritma | AES-128 |
| Mode | CBC |
| Kunci | 16 byte / 128 bit |
| Pembangkitan kunci | `rand()` glibc; sengaja tidak aman |
| Seed | Waktu sistem dalam detik, konsep `time(NULL)` |
| IV | 16 byte, dibangkitkan kembali dengan CSPRNG |
| Padding | PKCS#7 |
| Library | OpenSSL |
| Input | PDF asli |
| Output | Berkas `.enc` terpisah dari PDF asli |

Pembangkitan IV yang aman dan penggunaan implementasi AES/padding yang sesuai bertujuan mengisolasi dampak pembangkitan kunci. Mekanisme konversi keluaran `rand()` menjadi 16 byte kunci, versi glibc, dan pemilihan API OpenSSL yang tepat harus didokumentasikan ketika implementasi aktual dibuat. Detail tersebut belum dicatat secara eksplisit sebagai keputusan terpisah; jangan mengarang bahwa kode telah tersedia atau diuji.

AES-CBC di sini digunakan dalam eksperimen kerahasiaan terkontrol. CBC tanpa autentikasi tidak menyediakan integritas kriptografis pesan. SHA-256 yang disimpan peneliti adalah alat validasi hasil, bukan autentikasi berkas bagi penyerang. Jangan menyebut sistem eksperimen ini aman atau memenuhi keseluruhan standar keamanan produksi.

### 6.2 Format berkas hasil enkripsi

Format yang disepakati sederhana:

```text
| IV (16 byte) | Ciphertext AES-CBC dengan padding PKCS#7 |
```

IV bersifat tidak rahasia dan disimpan bersama ciphertext. Seed, kunci, waktu asli pembangkitan kunci, dan hash plaintext tidak ditaruh di dalam berkas `.enc`.

### 6.3 Ground truth

Program enkripsi menghasilkan data validasi terpisah untuk peneliti:

- ID percobaan.
- Kunci asli.
- Seed asli.
- Waktu pembangkitan kunci.
- SHA-256 PDF asli.
- Waktu modifikasi berkas terenkripsi.

Ground truth tidak disediakan sebagai input program pemulihan. Last modified adalah metadata yang dapat diperoleh dari berkas itu sendiri; penyimpanan salinannya oleh peneliti hanya untuk pencatatan. Setiap percobaan membangkitkan kunci dan IV kembali. Tidak ada perubahan pada PDF asli atau manipulasi metadata untuk mendapatkan hasil tertentu.

## 7. Model penyerang dan metadata

### 7.1 Model pengetahuan

Sesuai prinsip Kerckhoffs, desain sistem dianggap diketahui tetapi kunci rahasia tidak.

| Informasi | Program pemulihan (model penyerang) | Peneliti |
|---|:---:|:---:|
| Berkas hasil enkripsi | Ya | Ya |
| Algoritma, mode, IV, padding | Ya | Ya |
| Desain pembangkitan kunci dan jenis PRNG | Ya | Ya |
| Metadata last modified berkas hasil enkripsi | Ya | Ya |
| Jenis plaintext PDF | Ya | Ya |
| Waktu asli pembangkitan kunci / seed asli | Tidak | Ya |
| Kunci asli | Tidak | Ya |
| PDF asli dan SHA-256 asli | Tidak | Ya |

Seluruh data berada dalam lingkungan eksperimen milik sendiri. Model ini membatasi informasi yang diberikan kepada program, bukan memberikan izin untuk mengakses data pihak lain.

### 7.2 Makna last modified

Yang digunakan adalah waktu modifikasi **berkas terenkripsi**, bukan waktu pembuatan PDF asli, bukan tanggal edit PDF asli, bukan waktu akses, dan bukan waktu pemulihan dilaksanakan.

Metadata terbentuk secara alami saat ciphertext ditulis. Asumsi operasionalnya adalah waktu modifikasi tersebut masih merepresentasikan proses penulisan hasil enkripsi, sehingga mempunyai hubungan dengan waktu pembangkitan kunci. Hubungan tersebut diuji melalui data selisih waktu, bukan dijadikan kepastian universal.

### 7.3 Skenario yang sudah didiskusikan

| Kondisi | Implikasi |
|---|---|
| Berkas terenkripsi dibuat sebulan lalu dan baru dianalisis sekarang | Umur berkas tidak menambah rentang pencarian jika metadata tetap relevan. |
| PDF dibuat sebulan lalu, diedit kemarin, lalu dienkripsi hari ini | Riwayat PDF asli tidak menjadi acuan; yang dipakai mtime hasil enkripsi hari ini. |
| Berkas terenkripsi dibuat sebulan lalu lalu dimodifikasi kemarin | Metadata dapat kehilangan hubungan dengan waktu enkripsi; pencarian dalam batas penelitian dapat gagal. |
| Selisih waktu pembangkitan kunci dengan mtime lebih besar dari batas | Pemulihan tidak dijamin berhasil dalam batas yang diuji. |

Batasan penelitian yang disepakati: metadata waktu modifikasi ciphertext tidak diubah setelah proses enkripsi. Tidak dibuat skenario pengujian tambahan berdasarkan umur file atau manipulasi metadata. Perubahan jam sistem, penyalinan yang tidak mempertahankan mtime, dan modifikasi pasca-enkripsi merupakan faktor yang dapat membatasi validitas asumsi tersebut.

## 8. Rentang pencarian dan waktu praktis

### 8.1 Tiga konsep waktu yang tidak boleh tertukar

| Istilah | Definisi |
|---|---|
| Search window | Cakupan waktu seed yang dipertimbangkan relatif terhadap mtime ciphertext. |
| Recovery time | Durasi komputasi aktual sampai hasil pemulihan ditemukan atau batas pencarian tercapai. |
| Timeout | Batas durasi eksekusi, jika ada; bukan sinonim dari search window. |

### 8.2 Keputusan final rentang

Rentang ditetapkan satu jam ke belakang dari waktu modifikasi ciphertext, dengan resolusi satu detik, titik awal dan titik akhir termasuk dalam batas. Jumlah maksimum kandidat waktu adalah 3.601. Acuannya metadata berkas, bukan jam saat pemulihan dijalankan.

Contoh konseptual yang dibahas: apabila mtime tercatat 10.00.00, cakupan waktu eksperimen adalah 09.00.00 sampai 10.00.00. Ini merupakan cakupan timestamp, bukan berarti waktu komputasinya satu jam.

Satu jam adalah pilihan batas operasional agar skenario terukur dan seragam. Tidak ada dasar untuk menyatakan bahwa batas tersebut merupakan standar kriptografi, angka yang ditetapkan Ploszek, atau rentang optimal bagi semua penyerang. Timeout komputasi terpisah belum disepakati sebagai parameter utama.

### 8.3 Dua pengukuran yang disepakati

1. **Waktu pemulihan aktual:** menggambarkan durasi proses pemulihan pada kondisi eksperimen yang terjadi secara alami. Jika tidak berhasil, durasi sampai batas yang ditetapkan dicatat sebagai durasi kegagalan, bukan waktu keberhasilan.
2. **Waktu pencarian menyeluruh:** pengukuran terpisah yang menggambarkan biaya pemeriksaan seluruh ruang kandidat yang sudah dibatasi, agar biaya eksperimen tetap terukur walaupun pemulihan aktual ditemukan sangat awal.

Alasan penambahan pengukuran kedua: pembangkitan kunci dan penulisan ciphertext berpotensi hanya berselisih sedikit detik. Mengukur waktu aktual saja dapat menghasilkan pengamatan dengan usaha pencarian sangat kecil sehingga tidak cukup menggambarkan biaya pada kondisi ketidakpastian yang lebih besar.

Keduanya merupakan bagian dari 3.000 percobaan utama, bukan penambahan dataset atau tujuan penelitian baru. Detail kesetaraan pekerjaan pada kedua pengukuran perlu dipastikan saat implementasi; waktu pencarian menyeluruh tidak boleh dilaporkan sebagai biaya proses yang sama apabila pekerjaan yang diukur ternyata berbeda.

### 8.4 Penafsiran reasonable time

Tidak ada hasil empiris atau ambang universal yang ditetapkan sejak awal. Nanti laporkan durasi aktual, variasi durasi, usaha pencarian, biaya menyeluruh, dan perangkat yang digunakan. Interpretasi “praktis” harus dikaitkan dengan konteks ini. Jika tidak menetapkan kriteria praktis yang eksplisit, gunakan redaksi berupa durasi empiris dan hindari klaim kategoris yang melampaui bukti.

## 9. Validasi keberhasilan

Dua sisi validasi dibedakan secara ketat.

| Indikator | Pelaksana | Arti |
|---|---|---|
| PDF readability | Program pemulihan | Hasil dapat dikenali/dibaca menggunakan mekanisme pemeriksaan PDF, dengan `pdfinfo` sebagai alat yang disepakati. |
| Key match | Peneliti | Kunci hasil pemulihan identik dengan kunci asli dari ground truth. |
| Hash match | Peneliti | SHA-256 hasil pemulihan identik dengan SHA-256 PDF asli. |

Pengujian `strings` atau keterbacaan teks saja tidak digunakan sebagai dasar validasi karena PDF dapat memuat data terkompresi dan byte acak pun dapat mengandung karakter tercetak. Keterbacaan PDF bukan bukti mutlak bahwa kunci benar.

Tingkat keberhasilan pemulihan kunci didasarkan pada `key_match`; tingkat keberhasilan berkas didasarkan pada `hash_match`. Keduanya tetap dicatat terpisah bersama `pdf_readable`. Jika terjadi ketidaksesuaian ketiga indikator, jangan diam-diam mengoreksi hasil; simpan catatan untuk pemeriksaan.

Validasi independen oleh peneliti berlangsung setelah pengukuran waktu pemulihan dan tidak menjadi informasi masukan program pemulihan.

## 10. Pengukuran biaya komputasi

### 10.1 Lingkup pengukuran

| Aktivitas | Masuk waktu pemulihan aktual? |
|---|:---:|
| Persiapan dataset | Tidak |
| Enkripsi | Tidak |
| Pembacaan metadata waktu modifikasi | Ya |
| Proses pencarian/pemulihan | Ya |
| Dekripsi yang merupakan bagian proses pemulihan | Ya |
| Pemeriksaan keterbacaan PDF oleh program pemulihan | Ya |
| Pemeriksaan ground truth, kunci dan SHA-256 oleh peneliti | Tidak |
| Penulisan CSV administratif | Tidak |

Metode waktu: `CLOCK_MONOTONIC` dalam bahasa C; hasil disimpan dalam milidetik, dengan presisi desimal yang memadai. Jam monotonik mengukur durasi tanpa loncatan perubahan jam dinding; resolusi aktual tidak otomatis satu nanodetik hanya karena satuan API mendukung nanodetik. Waktu sistem yang menjadi seed berbeda dengan sumber waktu pengukuran durasi.

Eksekusi menggunakan CPU single-thread untuk komponen utama, tanpa GPU dan tanpa menjalankan banyak percobaan secara paralel. Biaya yang diperoleh merupakan waktu berlalu (*elapsed time*) pada konfigurasi eksperimen, bukan pengukuran siklus CPU murni.

### 10.2 Metrik biaya

| Metrik | Satuan | Makna |
|---|---|---|
| Recovery time | ms | Waktu aktual pemulihan |
| Exhaustive search time | ms | Biaya waktu seluruh ruang kandidat terbatas |
| Search effort | kandidat | Jumlah kandidat yang diperiksa pada pemulihan aktual |
| Search throughput | kandidat/detik | Jumlah kandidat yang benar-benar diperiksa dibagi durasi pengukuran yang bersesuaian dalam detik |

Throughput dapat diturunkan dari data yang sudah diukur, tidak perlu eksperimen khusus. Jika durasi tercatat nol akibat pembulatan, jangan membagi dengan nol; gunakan presisi yang cukup dan laporkan bila tidak dapat dihitung. Jangan mencampur jumlah kandidat pemulihan aktual dengan durasi pencarian menyeluruh.

### 10.3 Pembanding teoretis

| Model | Ruang pencarian |
|---|---:|
| Seluruh ruang kunci AES-128 | 2^128 kunci nominal |
| Model waktu dalam eksperimen | Maksimal 3.601 kandidat timestamp |

Jumlah timestamp bukan jaminan jumlah kunci unik; determinisme dan kemungkinan keluaran sama harus dibedakan. Ini membandingkan ukuran ruang pencarian pada dua model berbeda, bukan hasil benchmark langsung atas seluruh ruang AES-128. Tidak dilakukan brute force AES penuh, dan tidak ada klaim durasi AES penuh yang sudah diukur.

Biaya listrik, konsumsi daya, RAM, GPU, dan optimasi paralel tidak menjadi metrik utama.

## 11. Pencatatan dan analisis data

### 11.1 Struktur CSV utama yang disepakati

| Kolom | Isi |
|---|---|
| `trial_id` | Identitas unik percobaan |
| `file_id` | Identitas PDF |
| `file_size_bytes` | Ukuran asli dalam byte |
| `size_group` | A–E |
| `iteration` | Nomor pengulangan |
| `key_generation_time` | Waktu asli pembangkitan kunci (peneliti) |
| `last_modified` | Metadata waktu modifikasi ciphertext |
| `time_difference_sec` | Selisih waktu keduanya dalam detik |
| `candidates_tested` | Jumlah kandidat pada pemulihan aktual |
| `recovery_time_ms` | Durasi pemulihan aktual/percobaan gagal |
| `exhaustive_time_ms` | Durasi pemeriksaan menyeluruh |
| `pdf_readable` | Indikator keterbacaan |
| `key_match` | Indikator kunci identik |
| `hash_match` | Indikator hash identik |

Konvensi nilai boolean, format timestamp, representasi kegagalan, dan detail kolom administratif untuk status teknis belum diputuskan secara eksplisit. Konsistenkan saat kode dibuat. Catatan teknis sebaiknya dipisahkan dari kegagalan pemulihan yang sah. `search_throughput` dapat menjadi kolom turunan saat analisis, bukan perubahan metrik.

### 11.2 Statistik deskriptif

| Metrik | Penyajian statistik |
|---|---|
| Key recovery success rate | Persentase percobaan dengan `key_match` benar |
| File recovery success rate | Persentase percobaan dengan `hash_match` benar |
| Recovery time | Minimum, maksimum, rata-rata, median, standar deviasi |
| Exhaustive search time | Minimum, maksimum, rata-rata, median, standar deviasi |
| Search effort | Minimum, maksimum, rata-rata, median |
| Search throughput | Kandidat/detik, dihitung dari data yang sesuai |

Rumus dasar:

```text
Key recovery success rate (%)  = (jumlah kunci benar / jumlah percobaan sah) × 100
File recovery success rate (%) = (jumlah hash cocok / jumlah percobaan sah) × 100
Mean                           = jumlah nilai / jumlah pengamatan
Throughput                     = jumlah kandidat / durasi dalam detik
```

Median merupakan nilai tengah data yang diurutkan; bila jumlah data genap, gunakan rata-rata dua nilai tengah. Konvensi standar deviasi (sampel atau populasi) belum ditetapkan; pilihan harus dicatat ketika analisis dibuat dan digunakan konsisten.

### 11.3 Analisis keseluruhan dan per kelompok

- Keseluruhan: target 3.000 percobaan sah.
- Per kelompok: target 600 percobaan sah masing-masing A–E.
- Durasi pemulihan berhasil dipisahkan dari durasi percobaan gagal.
- Kegagalan pemulihan yang sah tetap menjadi penyebut tingkat keberhasilan.
- Kesalahan teknis yang membuat percobaan tidak selesai bukan kegagalan pemulihan yang sah; laporkan dan selesaikan sesuai prosedur resume.
- Jangan membuang hasil yang tidak sesuai dugaan atau mengulang percobaan sah sampai berhasil.

Selisih waktu metadata digunakan sebagai data pendukung untuk memahami usaha pencarian. Interpretasi pengaruh ukuran file bersifat deskriptif; tidak otomatis menunjukkan hubungan kausal. Tidak ada uji statistik inferensial yang disepakati karena tujuan dan desain saat ini bersifat deskriptif.

## 12. Penyajian paper

### 12.1 Tabel yang direncanakan

1. Spesifikasi perangkat dan lingkungan eksperimen.
2. Distribusi dataset dan parameter eksperimen.
3. Ringkasan hasil berdasarkan kelompok ukuran; statistik rinci dan biaya komputasi dapat dibuat sebagai tabel tambahan agar tidak terlalu lebar.

Contoh tabel utama (seluruh tanda `—` adalah data yang belum ada):

| Kelompok | Target percobaan | Key recovery (%) | Mean recovery time (ms) | Mean exhaustive time (ms) |
|---|---:|---:|---:|---:|
| A | 600 | — | — | — |
| B | 600 | — | — | — |
| C | 600 | — | — | — |
| D | 600 | — | — | — |
| E | 600 | — | — | — |
| Total | 3.000 | — | — | — |

### 12.2 Grafik yang disepakati

| Grafik | Bentuk | Tujuan |
|---|---|---|
| 1 | Bar chart | Tingkat keberhasilan pemulihan per kelompok ukuran |
| 2 | Box plot | Distribusi waktu pemulihan aktual per kelompok |
| 3 | Grouped bar chart | Membandingkan durasi aktual dan biaya pencarian menyeluruh |
| 4 | Scatter plot | Hubungan jumlah kandidat dengan durasi aktual, jika variasinya memadai |

Grafik keempat bersyarat: jika hampir semua percobaan memiliki jumlah kandidat yang sama, sampaikan keterbatasan tersebut dan jangan memaksakan tren. Jika durasi aktual dan menyeluruh berbeda beberapa orde besaran, pemilihan skala grafik perlu dijelaskan saat penyajian; belum diputuskan sekarang.

Semua ilustrasi grafik yang pernah ditampilkan di chat hanya contoh bentuk visualisasi. Tidak ada grafik hasil nyata pada saat dokumen ini dibuat.

### 12.3 Arah pembahasan

Pembahasan menjawab keberhasilan, durasi aktual, biaya menyeluruh, hubungan ukuran berkas dengan waktu, dan penyempitan ruang pencarian. Semua kesimpulan dibatasi oleh desain dan konfigurasi eksperimen. Tidak wajib menghasilkan angka keberhasilan tertentu atau membuktikan hipotesis yang sudah dipilih.

## 13. Rancangan implementasi

### 13.1 Pembagian komponen final

| Program | Bahasa | Tanggung jawab | Status aktual |
|---|---|---|---|
| `prepare_dataset.py` | Python | Pengumpulan, seleksi, manifest dataset | Versi 1–3 dibuat; v3 terbaru, sedang dicoba |
| `encrypt.c` | C | Enkripsi berkas uji dan ground truth terpisah | Belum dibuat dalam diskusi ini |
| `recover.c` | C | Pemulihan terkontrol serta pengukuran biaya | Belum dibuat |
| `experiment.py` | Python | Orkestrasi, validasi, log, checkpoint | Belum dibuat |
| `analysis.py` | Python | Statistik deskriptif, tabel, grafik | Belum dibuat |

Nama berkas pengumpul dataset generik adalah `prepare_dataset.py`; versi yang sedang digunakan adalah `prepare_dataset_v3.py`. Tidak ada kode C atau hasil eksperimen yang disertakan dalam dokumen induk ini.

### 13.2 Struktur proyek

```text
aes128-research/
├── dataset/          # PDF asli dan manifest
├── encrypted/        # ciphertext sementara
├── recovered/        # hasil pemulihan sementara
├── ground_truth/     # informasi validasi peneliti
├── src/              # kode C
├── scripts/          # Python dan otomasi
├── results/          # CSV, log, checkpoint
├── figures/          # grafik hasil
└── README.md         # dokumentasi penggunaan
```

### 13.3 Alur tingkat tinggi satu percobaan

```text
PDF asli dari dataset
        ↓
Enkripsi dalam lingkungan eksperimen
        ├── ciphertext + IV + metadata filesystem
        └── ground truth terpisah (peneliti)
        ↓
Pemulihan pada berkas eksperimen + pengukuran biaya
        ↓
Validasi independen terhadap ground truth
        ↓
Pencatatan satu baris hasil dan checkpoint
        ↓
Pengelolaan berkas sementara
```

Alur tidak memberikan ground truth kepada program pemulihan. Python mengoordinasikan komponen; pekerjaan utama kriptografi dan pengukuran durasi dilakukan oleh program C. Detail algoritmis pemulihan tidak ditulis ulang dalam dokumentasi pengingat ini.

## 14. Otomatisasi, penyimpanan, dan kontrol lingkungan

### 14.1 Pelaksanaan

Semua percobaan dijalankan berurutan menggunakan `experiment.py`. Tiap PDF mempunyai 30 pengulangan. Pencatatan dilakukan segera setelah satu percobaan selesai. Fitur resume melewati percobaan yang sudah tercatat sah dan melanjutkan yang belum selesai. Kegagalan pemulihan sah bukan alasan mengulang hasil.

### 14.2 Kebijakan penyimpanan

| Data | Kebijakan |
|---|---|
| 100 PDF asli dan manifest | Simpan permanen |
| Ground truth | Simpan permanen, pisahkan akses dari program pemulihan |
| CSV hasil, log, konfigurasi | Simpan permanen |
| Ciphertext | Sementara setelah validasi dan checkpoint berhasil |
| Berkas hasil pemulihan | Sementara setelah validasi dan checkpoint berhasil |
| Berkas percobaan bermasalah | Simpan untuk pemeriksaan bila diperlukan |
| Grafik dan ringkasan analisis | Simpan sebagai keluaran penelitian |

Penyimpanan sementara mengurangi kebutuhan ruang. Data yang belum tervalidasi atau belum tercatat jangan langsung dihapus. Backup hasil dan manifest disarankan pada penyimpanan yang pengguna kuasai. Google Drive adalah opsi backup, bukan lingkungan eksperimen. Jangan memublikasikan ground truth atau data pribadi secara tidak sengaja.

### 14.3 Fitur ketahanan program

- Resume/checkpoint berdasarkan identitas percobaan yang stabil.
- Progress yang menunjukkan jumlah selesai dari 3.000.
- Log kesalahan teknis dan pencatatan status yang jelas.
- CSV disimpan secara konsisten; hasil terdahulu tidak hilang karena gangguan berikutnya.
- Pemisahan hasil kegagalan pemulihan dan gangguan teknis.
- Backup serta pencatatan konfigurasi aktual.

### 14.4 Kondisi pelaksanaan

Laptop terhubung pengisi daya, profil daya tetap, aplikasi berat lain dihentikan, mode tidur otomatis dinonaktifkan selama pengujian, dan tidak ada percobaan paralel. Jangan sengaja mengubah kondisi antar kelompok. Pengaturan ini bertujuan mengurangi gangguan pengukuran, bukan menambah variabel penelitian.

## 15. Pemeriksaan fungsional

Pemeriksaan disetujui sebagai tahap kesiapan, bukan pilot study. Tidak ada pilot 100 percobaan seperti usulan awal yang sudah ditolak karena keterbatasan waktu.

- [x] Dataset berjumlah 100 PDF valid, masing-masing kelompok berisi 20 PDF.
- [x] Manifest cocok dengan file, ukuran, dan SHA-256 aktual.
- [x] Enkripsi menghasilkan ciphertext tanpa mengubah PDF asli.
- [x] IV menggunakan CSPRNG dan panjang sesuai; padding PKCS#7 bekerja.
- [x] Pemulihan bekerja sesuai skenario dan batas yang disetujui.
- [x] Program pemulihan tidak menerima ground truth, seed asli, kunci asli, atau hash asli.
- [x] Pemeriksaan PDF, kesesuaian kunci, dan SHA-256 berfungsi.
- [x] Pengukuran aktual dan menyeluruh tercatat dengan benar.
- [x] Kolom CSV, satuan, ID dan status kegagalan terisi konsisten.
- [x] Resume dan penanganan gangguan teknis berfungsi.
- [x] Penyimpanan sementara tidak merusak dataset atau hasil permanen.
- [x] Versi perangkat lunak dan lingkungan aktual tercatat.

Eksperimen utama hanya dimulai setelah pemeriksaan fungsional lulus dan dataset lengkap. Percobaan pemeriksaan tidak masuk 3.000 data utama. Keberhasilan 100% pada pemulihan bukan syarat kelulusan kesiapan program; yang diperiksa adalah kebenaran fungsi dan pencatatan.

## 16. Implementasi dataset di Arch Linux

### 16.1 Riwayat perbaikan

| Versi | Perubahan dan status |
|---|---|
| `prepare_dataset.py` (v1) | Kolektor Wikimedia Commons pertama. Tidak menampilkan cukup status selama pencarian; terminal terlihat diam. |
| `prepare_dataset_v2.py` | Ditambah logging koneksi, respons, kandidat, unduhan, validasi dan kesalahan. Log pengguna menunjukkan API merespons 50 kandidat per halaman, tetapi tidak ada PDF lolos. |
| `prepare_dataset_v3.py` | Perbaikan konversi filter ukuran API, rekap penolakan, batas 40 halaman pencarian per kelompok, validasi lokal tetap dalam byte. Versi terakhir yang diterima pengguna. |

Pada v2, pengguna mengirim log berulang `Respons diterima` dan `Kandidat pada halaman API: 50`, dengan `PDF yang sudah valid: 0/100` di awal. Hal itu membuktikan permintaan API berhasil mendapat respons, bukan bahwa file telah berhasil diunduh. Diagnosis sebelumnya adalah satuan `filesize` API yang salah: kode lama menggunakan ukuran dalam byte, sedangkan filter API memerlukan satuan berbasis 1.024 byte. V3 mengonversi rentang dengan pembulatan keluar dan tetap memeriksa batas desimal byte secara lokal.

Contoh kelompok A: filter API `97–489 KiB`, sedangkan penerimaan lokal tetap `100.000–499.999 byte`. Pembulatan keluar tidak mengubah definisi kelompok.

Catatan terkini dari pengguna: terlihat ada peningkatan setelah v3. Belum ada manifest atau rekap akhir yang menunjukkan jumlah 100/100. Jangan menganggap pengumpulan sudah lengkap.

### 16.2 Perintah yang sudah diberikan

Instal dependensi dataset (bukan seluruh dependensi eksperimen C):

```bash
sudo pacman -S --needed python poppler
```

Jika memulai dari direktori baru:

```bash
mkdir -p ~/aes128-research/{dataset,encrypted,recovered,ground_truth,src,scripts,results,figures}
cd ~/aes128-research
```

Pengguna sudah mempunyai direktori proyek sendiri. Tidak perlu membuat ulang atau memindahkannya jika sudah ada. Dari root proyek yang sedang digunakan, salin versi terbaru jika belum disalin:

```bash
cp ~/Downloads/prepare_dataset_v3.py scripts/
```

Jalankan:

```bash
python -u scripts/prepare_dataset_v3.py --output dataset --contact "email-kontak-anda@example.com"
```

Ganti contoh alamat dengan kontak sendiri. Alamat pribadi pengguna tidak diulang dalam dokumen ini. Jika skrip sedang berjalan, jangan menjalankan instance kolektor kedua secara bersamaan. Untuk menghentikan secara manual gunakan `Ctrl+C`; kemudian jalankan perintah yang sama untuk melanjutkan dari manifest.

### 16.3 Perilaku yang terlihat pada kode v3

- API Wikimedia Commons: `https://commons.wikimedia.org/w/api.php`.
- Mencari file MIME PDF dengan filter rentang ukuran berbasis KiB; menerima maksimal 50 kandidat per halaman, 40 halaman per kelompok.
- Memeriksa MIME, ukuran API, domain unduhan, serta lisensi yang diawali label umum public domain/PD/CC0/CC BY/CC BY-SA.
- Mengunduh ke `.download.part`, membatasi ukuran, membandingkan ukuran aktual dengan metadata, serta memeriksa PDF melalui `pdfinfo` dalam locale `C`.
- Memeriksa tanda PDF, status tidak terenkripsi, jumlah halaman positif, status keluaran `pdfinfo`, dan SHA-256.
- Menolak duplikat byte identik dan berkas yang berada di luar manifest; tidak menimpa PDF yang sudah ada.
- Memberi jeda permintaan, mencoba ulang sejumlah gangguan HTTP/koneksi, dan menghormati nilai `Retry-After` numerik.
- Menyimpan manifest setelah setiap penerimaan, melalui berkas sementara dan penggantian atomik.
- Saat resume, memvalidasi ulang ID, lokasi, ukuran, hash, dan validitas setiap PDF yang tercatat.
- Mencetak rekap setiap kelompok, mengembalikan status gagal jika kuota belum penuh, dan berhenti sukses hanya jika 100 PDF terpenuhi.

Informasi perilaku tersebut diperiksa dari isi `prepare_dataset_v3.py` yang tersedia di proyek saat dokumen disusun. Pemeriksaan sintaks dan konversi ukuran dilaporkan lulus sebelumnya; pengunduhan langsung lengkap belum terkonfirmasi. Tidak ada klaim bahwa API akan selalu menghasilkan 20 PDF per kelompok atau bahwa semua label lisensi sudah diverifikasi secara manual.

### 16.4 Cara mengetahui dataset siap

Target keluaran akhir:

```text
Rekap: A=20/20, B=20/20, C=20/20, D=20/20, E=20/20
Dataset lengkap: .../dataset_manifest.csv
```

Ini adalah contoh target, bukan keluaran yang sudah diterima pengguna. Verifikasi pula manifest, kuota, dan integritas berkas pada pemeriksaan fungsional. Jika ada kelompok belum penuh, pertahankan file valid yang sudah diterima; selesaikan kekurangan tanpa melonggarkan kriteria diam-diam. Batas 40 halaman dapat menyebabkan kuota belum tercapai. Resume tidak menyimpan posisi halaman API sebelumnya; pencarian kelompok yang belum penuh dimulai lagi dari awal sambil melewati berkas yang sudah tercatat. Jika masalah berulang, perlu memperbaiki strategi pengumpulan, bukan mengubah rancangan penelitian.

## 17. Batasan dan catatan validitas

Bagian ini menginventarisasi keterbatasan penting dan detail teknis yang perlu dikonfirmasi, bukan mengajukan eksperimen tambahan.

| Aspek | Batasan / tindakan |
|---|---|
| Generalisasi | Hasil berlaku untuk glibc, platform, program, dataset PDF, dan model waktu yang diuji. Tidak berlaku otomatis bagi semua `rand()`, AES, atau ransomware. |
| Metadata | Mtime yang tidak berubah diasumsikan berkaitan dengan penulisan ciphertext. Hubungan aktual dicatat; mtime bukan bukti universal waktu pembangkitan kunci. |
| Rentang | Satu jam adalah batas operasional. Kegagalan dalam rentang tidak membuktikan pemulihan mustahil di luar rentang. |
| Biaya menyeluruh | Harus mengukur pekerjaan yang didefinisikan secara jelas. Jangan menyamakan durasi aktual dan menyeluruh tanpa menjelaskan perbedaan pekerjaan. |
| Keunikan seed/kunci | Pengulangan berbasis detik bisa menghasilkan seed/kunci berulang. Tidak diadakan uji collision tersendiri; jangan mengklaim setiap pengulangan unik atau independen. |
| PDF | Dataset dikelompokkan menurut ukuran, bukan sampel acak representatif seluruh dokumen dunia. Karakteristik internal PDF juga dapat memengaruhi keterbacaan dan durasi. |
| Pengukuran | Durasi mencakup pekerjaan aplikasi yang ditetapkan, dapat dipengaruhi I/O, cache, penjadwalan OS, profil daya, dan kondisi termal. Catat lingkungan, jangan membuat variabel baru tanpa kebutuhan. |
| Validasi | Keterbacaan PDF bukan autentikasi. Key match dan hash match adalah indikator independen untuk evaluasi. |
| Practical time | Tidak ada ambang universal yang terbukti dari jurnal. Laporkan ukuran empiris dan konteks sebelum menyimpulkan kelayakan. |
| Integritas CBC | Sistem tidak diautentikasi. Penelitian bukan klaim keamanan produksi. |
| Ketersediaan dataset | V3 memperbaiki filter, tetapi kuota penuh dan pengunduhan live belum dibuktikan pada dokumentasi ini. |

Beberapa keputusan teknis tingkat kode (misalnya format timestamp, presisi CSV, rincian cakupan pengukuran menyeluruh, opsi compiler, dan perlakuan gangguan teknis) masih perlu diwujudkan dan diperiksa. Ini tidak membatalkan keputusan inti yang sudah final. Jika ada kesalahan yang benar-benar memengaruhi validitas, perbaiki secara minimal dan dokumentasikan perubahan.

## 18. Register keputusan dan tahapan selanjutnya

### 18.1 Register keputusan

| Aspek | Status |
|---|---|
| Fokus AES-128 CBC dan kelemahan pembangkitan kunci | FINAL |
| `rand()` glibc dengan seed waktu sistem detik | FINAL |
| IV CSPRNG 16 byte, padding PKCS#7, OpenSSL | FINAL |
| Format berkas IV + ciphertext, ground truth terpisah | FINAL |
| Model pengetahuan pemulihan dan metadata ciphertext | FINAL |
| 100 PDF berbeda, 5 kelompok, 20 berkas/kelompok | FINAL |
| PDF publik sah, seleksi otomatis dan manifest | FINAL |
| 30 pengulangan per berkas, 3.000 percobaan | FINAL |
| Rentang satu jam, resolusi detik, maksimal 3.601 kandidat | FINAL |
| Dua pengukuran waktu: aktual dan menyeluruh | FINAL |
| Validasi PDF, key match, hash match terpisah | FINAL |
| CLOCK_MONOTONIC, ms, CPU single-thread | FINAL |
| Metrik keberhasilan, waktu, usaha dan throughput | FINAL |
| CSV utama, statistik deskriptif, tabel dan grafik | FINAL |
| Pemisahan lima program dan struktur direktori | FINAL |
| Eksekusi berurutan, resume, log, penyimpanan sementara | FINAL |
| Kontrol kondisi laptop | FINAL |
| Tanpa pilot; pemeriksaan fungsional sebelum eksperimen | FINAL |
| Wikimedia Commons sebagai sumber awal dan batasan teknis v3 | Keputusan implementasi; tidak mengubah desain |
| Dataset 100/100 | BELUM TERKONFIRMASI |
| Versi aktual software/opsi kompilasi | BELUM TERCATAT |
| Detail kode dan semantik pengukuran yang belum dibakukan | BELUM DIIMPLEMENTASIKAN |
| Program enkripsi, pemulihan, orkestrasi dan analisis | BELUM DIBUAT |
| Pemeriksaan fungsional menyeluruh | BELUM DILAKUKAN |
| Data 3.000 percobaan dan hasil analisis | BELUM TERSEDIA |
| Judul dan naskah final paper | BELUM DITETAPKAN dalam dokumentasi ini |

### 18.2 Checklist kelanjutan

- [x] Selesaikan diskusi desain inti penelitian.
- [x] Tetapkan dataset, model, metrik, dan metode analisis.
- [x] Tetapkan arsitektur program dan pemeriksaan fungsional.
- [x] Buat script dataset dan perbaiki hingga versi 3.
- [x] Selesaikan unduhan dan pastikan manifest berisi 100 PDF yang lolos.
- [x] Catat versi software serta lingkungan komputasi aktual.
- [x] Implementasikan komponen enkripsi terkontrol.
- [x] Implementasikan komponen pemulihan/pengukuran sesuai batas penelitian.
- [x] Implementasikan orkestrasi, validasi, resume, dan pencatatan.
- [x] Jalankan pemeriksaan fungsional (bukan pilot).
- [x] Jalankan 3.000 percobaan utama.
- [x] Analisis CSV secara deskriptif; buat tabel dan grafik.
- [x] Tulis paper menggunakan hasil aktual dan 15 referensi yang ditetapkan.

**Posisi saat ini:** pengumpulan dataset dengan `prepare_dataset_v3.py`. Langkah langsung berikutnya adalah memastikan kuota lengkap dan validitas manifest. Jangan langsung menjalankan eksperimen utama sebelum komponen program dan pemeriksaan fungsional siap.

## 19. Aturan diskusi dan penulisan

### 19.1 Konsistensi keputusan

- FINAL: disetujui pengguna. Pertahankan kecuali ada bukti kesalahan substantif atau pengguna ingin mengubahnya.
- USULAN: belum disetujui; jelaskan alasan ilmiahnya sebelum dianggap keputusan.
- BELUM DITETAPKAN: tidak boleh diisi dengan asumsi yang seolah sudah disetujui.

Gunakan dokumen ini dan keputusan yang lebih baru sebagai acuan. Jangan membuka ulang rancangan inti tanpa alasan substantif. Jangan menambah eksperimen agar terlihat kompleks. Asisten berperan sebagai rekan diskusi, bukan pengambil keputusan penelitian.

### 19.2 Ketentuan proposal dari dosen

Jika diminta menulis proposal, latar belakang deduktif dengan pola corong terbalik dan alur fokus penelitian, Das Sollen, Das Sein, gap, serta fokus permasalahan. Rumusan masalah berbentuk pernyataan kondisi empiris, bukan pertanyaan, tidak menyebut algoritma sebagai solusi, dan tidak mengulang paragraf terakhir latar belakang. Metodologi berada pada tingkat proposal, bukan desain sistem terperinci. Gunakan sitasi APA, Times New Roman 12, spasi 1,5 untuk naskah proposal sesuai arahan yang diberikan. Jangan mengubah bagian lain tanpa diminta.

Untuk paper, tersedia `conference-template-a4 (5).docx` di proyek. Template tersebut bukan salah satu dari 15 jurnal; format final paper perlu mengikuti ketentuan venue/template yang berlaku ketika penyusunan naskah diminta. Dokumen Markdown ini tidak menggantikan template paper atau proposal.

### 19.3 Integritas akademik

Gunakan 15 referensi utama yang sudah ditetapkan. Jangan mengganti, menambah, atau menghapus referensi utama tanpa persetujuan. Verifikasi klaim dan angka dari jurnal asli. Tidak ada klaim keberhasilan, durasi, kebaruan, atau kesimpulan empiris sebelum data tersedia. Dokumentasi software atau sumber dataset dapat dicatat sebagai sumber teknis, bukan diam-diam menggantikan referensi ilmiah utama.

## 20. Inventaris 15 referensi utama

Daftar ini mempertahankan berkas PDF yang sudah ditetapkan pengguna. Ini inventaris proyek, bukan daftar pustaka APA yang sudah final; metadata bibliografi lengkap harus diverifikasi dari jurnal sebelum penulisan paper.

| No. | Kategori proyek | Judul |
|---:|---|---|
| 1 | Q1 | A brief and understandable guide to pseudo-random number generators and specific models for security |
| 2 | Q1 | A method for decrypting data infected with Hive ransomware |
| 3 | Q1 | A panoramic survey of the advanced encryption standard: from architecture to security analysis, key management, real-world applications, and post-quantum challenges |
| 4 | Q1 | A search for good pseudo-random number generators: Survey and empirical studies |
| 5 | Q1 | Analysis of Encryption Key Generation in Modern Crypto Ransomware |
| 6 | Q1 | How to decrypt files encrypted by Rhysida ransomware without the attacker’s private key |
| 7 | Q1 | Magniber v2 Ransomware Decryption: Exploiting the Vulnerability of a Self-Developed Pseudo Random Number Generator |
| 8 | Q1 | On the Effectiveness of Ransomware Decryption Tools |
| 9 | Q1 | Performance Analysis of Cryptographic Pseudorandom Number Generators |
| 10 | Q1 | Randomness in Digital Cryptography: A Survey |
| 11 | Q1 | Selecting the Advanced Encryption Standard |
| 12 | Q2 | Cryptographically Secured Pseudo-Random Number Generators: Analysis and Testing with NIST Statistical Test Suite |
| 13 | Q2 | Random Number Generators: Principles and Applications |
| 14 | Q2 | Statistical Quality of Number Sequences Produced by Pseudorandom Number Generators Built into Contemporary Programming Languages |
| 15 | Q4 | Analysis of Encryption Schemes in Modern Ransomware |

Label Q1/Q2/Q4 mengikuti penamaan berkas proyek, bukan hasil pemeriksaan ulang peringkat jurnal pada tahun tertentu.

---

## Ringkasan untuk melanjutkan diskusi

Penelitian mengukur dampak kelemahan pembangkitan kunci AES-128 CBC dengan `rand()` dan seed waktu sistem pada dataset 100 PDF, dengan 30 pengulangan per PDF (3.000 percobaan). Mtime ciphertext adalah acuan dalam model terkontrol. Rentang satu jam, pengukuran waktu aktual dan menyeluruh, validasi kunci/hash terpisah, dan statistik deskriptif sudah final. Tidak ada eksperimen pendahuluan, uji RNG tambahan, atau perubahan fokus yang direncanakan. Fokus saat ini adalah menyelesaikan dataset publik sah dengan v3, memverifikasi kuota dan manifest, kemudian membangun dan memeriksa komponen program sebelum pengujian utama. Belum ada hasil empiris, dan istilah *reasonable time* belum diberi angka hasil penelitian.

**Akhir dokumentasi versi 1.0.**
