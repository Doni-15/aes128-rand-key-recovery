# Empirical Impact of Time-Seeded `rand()` Key Generation on AES-128-CBC

Eksperimen komputasional terkontrol untuk mengukur secara empiris dampak kelemahan pembangkitan kunci berbasis `rand()` (glibc) dengan *seed* waktu sistem (`time(NULL)`) terhadap keamanan efektif sistem enkripsi **AES-128 mode CBC**.

> **Disclaimer:** Proyek ini dibuat murni untuk keperluan penelitian akademik dan pengujian keamanan terkontrol pada dataset publik milik sendiri. Skema pembangkitan kunci di `encrypt.c` **sengaja dibuat lemah** dan tidak boleh digunakan pada sistem produksi.

## Ringkasan Temuan Utama

Pengujian dilakukan terhadap **100 berkas PDF publik** (5 kelompok ukuran: 100 KB–20 MB) dengan **30 pengulangan** per berkas (**3.000 percobaan sah**, **3.000 *seed* unik** pada eksekusi CPU *single-thread*). Program pemulihan hanya memanfaatkan berkas terenkripsi (`.enc`) dan metadata *last modified* (`mtime`) untuk melakukan pencarian mundur hingga 1 jam (maksimal 3.601 kandidat *timestamp*) tanpa akses terhadap *ground truth*.

| Metrik | Hasil Empiris (N = 3.000) |
|---|---|
| Key Recovery Rate (`key_match`) | **100,00%** (3.000 / 3.000) |
| File Recovery Rate (`hash_match`) | **100,00%** (3.000 / 3.000) |
| Ketidaksesuaian Validasi | **0 baris** |
| Rata-rata Waktu Pemulihan Aktual | **24,15 ms** (median: 19,14 ms) |
| Rata-rata Waktu Pencarian Menyeluruh (3.601 kandidat) | **30,72 ms** (median: 27,61 ms) |
| Rata-rata Throughput Pencarian Menyeluruh | **124.500,3 kandidat/detik** |

## Visualisasi Hasil

![Perbandingan Durasi Aktual vs Menyeluruh](figures/fig3_actual_vs_exhaustive_bar.png)
![Distribusi Waktu Pemulihan Aktual](figures/fig2_recovery_time_boxplot.png)

## Struktur Repositori

```text
aes128-research/
├── src/
│   ├── encrypt.c                  # Enkripsi AES-128-CBC (IV CSPRNG, kunci rand() time-seeded)
│   └── recover.c                  # Pemulihan kunci berbasis mtime & pengukuran CLOCK_MONOTONIC
├── scripts/
│   ├── prepare_dataset_v3.py      # Pengumpul 100 PDF publik sah dari Wikimedia Commons
│   ├── check_functional.py        # Uji fungsional terisolasi sebelum eksperimen utama
│   ├── encrypt_batch.py           # Orkestrasi enkripsi 3.000 percobaan (jeda 1 detik)
│   ├── recover_batch.py           # Orkestrasi pemulihan berurutan (single-thread)
│   ├── experiment.py              # Validasi independen (key_match & hash_match) + pencatatan CSV
│   └── analysis.py                # Statistik deskriptif & pembuatan 4 grafik
├── dataset/
│   └── dataset_manifest.csv       # Daftar 100 PDF uji, ukuran, SHA-256, dan lisensi
├── results/
│   ├── raw_experiment_data.csv    # Data mentah 3.000 percobaan
│   ├── summary_by_group.csv       # Ringkasan statistik per kelompok ukuran
│   ├── summary_tables.md          # Tabel ringkasan siap pakai
│   └── *_environment.log          # Log lingkungan komputasi aktual
└── figures/                       # 4 grafik hasil analisis (PNG 300 DPI)