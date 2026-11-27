# Ringkasan Statistik Deskriptif Eksperimen AES-128 CBC

- **Jumlah percobaan sah terbaca:** 3000 / 3.000
- **Jumlah seed waktu (`key_generation_time`) unik:** 3000
- **Konvensi standar deviasi:** standar deviasi sampel (`ddof=1`).
- **Pemisahan durasi:** statistik `recovery_time_ms` di tabel utama dihitung dari percobaan berhasil (`key_match = 1`); percobaan gagal tetap dihitung pada penyebut tingkat keberhasilan.
- **Ketidaksesuaian indikator (`pdf_readable`, `key_match`, `hash_match`):** 0 baris.

## Tabel 1. Ringkasan Utama per Kelompok Ukuran

| Kelompok | Percobaan | Seed Unik | Key Recovery (%) | File Recovery (%) | Mean Recovery Time (ms) | Median Recovery Time (ms) | Mean Exhaustive Time (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| A | 600 | 600 | 100.00 | 100.00 | 14.55 | 14.60 | 24.10 |
| B | 600 | 600 | 100.00 | 100.00 | 15.76 | 16.09 | 24.87 |
| C | 600 | 600 | 100.00 | 100.00 | 19.27 | 19.00 | 26.85 |
| D | 600 | 600 | 100.00 | 100.00 | 28.26 | 27.95 | 33.78 |
| E | 600 | 600 | 100.00 | 100.00 | 42.92 | 42.75 | 44.00 |
| Total | 3000 | 3000 | 100.00 | 100.00 | 24.15 | 19.14 | 30.72 |

## Tabel 2. Usaha Pencarian, Selisih Waktu, dan Throughput

| Kelompok | Kandidat (Min / Med / Mean / Maks) | Selisih Waktu Detik (Min / Med / Maks) | Exhaustive Time SD (ms) | Mean Exhaustive Throughput (kandidat/dtk) |
|---|---|---|---|---:|
| A | 1 / 1.0 / 1.00 / 1 | 0 / 0.0 / 0 | 2.67 | 150824.3 |
| B | 1 / 1.0 / 1.00 / 2 | 0 / 0.0 / 1 | 2.27 | 145921.4 |
| C | 1 / 1.0 / 1.00 / 2 | 0 / 0.0 / 1 | 2.76 | 135431.9 |
| D | 1 / 1.0 / 1.01 / 2 | 0 / 0.0 / 1 | 3.53 | 107710.7 |
| E | 1 / 1.0 / 1.03 / 2 | 0 / 0.0 / 1 | 4.32 | 82613.3 |
| Total | 1 / 1.0 / 1.01 / 2 | 0 / 0.0 / 1 | 8.12 | 124500.3 |
