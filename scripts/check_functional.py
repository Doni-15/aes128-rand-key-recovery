#!/usr/bin/env python3
"""Pemeriksaan fungsional (Bagian 15) di direktori sementara terisolasi.

Memverifikasi manifest/dataset, bin/encrypt, bin/recover, experiment.py,
dan recover_batch.py tanpa mencemari data eksperimen utama (3.000 percobaan).
"""
import argparse
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

GROUPS = {
    'A': ('A_100KB-500KB', 100_000, 499_999),
    'B': ('B_500KB-1MB', 500_000, 999_999),
    'C': ('C_1MB-5MB', 1_000_000, 4_999_999),
    'D': ('D_5MB-10MB', 5_000_000, 9_999_999),
    'E': ('E_10MB-20MB', 10_000_000, 20_000_000),
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def check(cond: bool, label: str, detail: str = '') -> None:
    if not cond:
        raise AssertionError(f'[GAGAL] {label}' + (f' — {detail}' if detail else ''))
    print(f'[OK] {label}' + (f' ({detail})' if detail else ''))


def verify_dataset(root: Path, verify_files: bool) -> list[dict]:
    manifest = root / 'dataset' / 'dataset_manifest.csv'
    check(manifest.is_file(), 'Manifest ditemukan', str(manifest))
    with manifest.open(newline='', encoding='utf-8-sig') as f:
        rows = list(csv.DictReader(f))
    expected_ids = {f'{g}{i:02d}' for g in GROUPS for i in range(1, 21)}
    check(len(rows) == 100 and {r['file_id'] for r in rows} == expected_ids,
          'Kuota manifest 100 PDF (20 per kelompok A-E)')
    counts = Counter(r['size_group'] for r in rows)
    check(all(counts[g] == 20 for g in GROUPS), 'Distribusi kelompok manifest seimbang', dict(counts))
    hashes = {r['sha256'].lower() for r in rows}
    check(len(hashes) == 100, '100 SHA-256 unik di manifest')

    if verify_files:
        for r in rows:
            fid = r['file_id']
            folder, lo, hi = GROUPS[fid[0]]
            pdf = root / 'dataset' / folder / f'{fid}.pdf'
            if not pdf.is_file():
                raise AssertionError(f'[GAGAL] File PDF tidak ditemukan: {pdf}')
            size = pdf.stat().st_size
            if not (lo <= size <= hi and size == int(r['file_size_bytes'])):
                raise AssertionError(f'[GAGAL] Ukuran tidak cocok untuk {fid}: {size}')
            if sha256(pdf) != r['sha256'].lower():
                raise AssertionError(f'[GAGAL] SHA-256 tidak cocok untuk {fid}')
        print('[OK] Seluruh 100 file PDF cocok dengan ukuran & SHA-256 manifest')
    else:
        print('[INFO] Verifikasi 100 file PDF dilewati (--skip-dataset-files)')
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path.cwd(), help='Direktori root aes128-research')
    parser.add_argument('--sample-pdf', type=Path, default=None, help='Path PDF uji kustom (opsional, default pakai dataset A01.pdf)')
    parser.add_argument('--skip-dataset-files', action='store_true', help='Lewati cek hash 100 PDF di disk (hanya cek manifest + alur program)')
    parser.add_argument('--keep-temp', action='store_true', help='Jangan hapus direktori sementara setelah uji')
    args = parser.parse_args()

    root = args.root.resolve()
    enc_bin = root / 'bin' / 'encrypt'
    rec_bin = root / 'bin' / 'recover'
    exp_py = root / 'scripts' / 'experiment.py'
    rec_batch_py = root / 'scripts' / 'recover_batch.py'

    print('=== PEMERIKSAAN FUNGSIONAL (TERISOLASI, BUKAN DATA UTAMA) ===')
    check(enc_bin.is_file() and os.access(enc_bin, os.X_OK), 'bin/encrypt siap dieksekusi')
    check(rec_bin.is_file() and os.access(rec_bin, os.X_OK), 'bin/recover siap dieksekusi')
    check(exp_py.is_file(), 'scripts/experiment.py tersedia')
    check(shutil.which('pdfinfo') is not None, 'pdfinfo (poppler) tersedia')

    rows = verify_dataset(root, verify_files=not args.skip_dataset_files)

    # Pilih 1 PDF untuk uji alur end-to-end di direktori sementara.
    if args.sample_pdf:
        sample_pdf = args.sample_pdf.resolve()
        check(sample_pdf.is_file(), 'Sample PDF kustom tersedia', str(sample_pdf))
        sample_size = sample_pdf.stat().st_size
        sample_hash = sha256(sample_pdf)
        sample_fid = 'A01'
    else:
        row_a01 = next(r for r in rows if r['file_id'] == 'A01')
        sample_pdf = root / 'dataset' / row_a01['relative_path']
        check(sample_pdf.is_file(), 'Sample PDF A01.pdf tersedia', str(sample_pdf))
        sample_size = int(row_a01['file_size_bytes'])
        sample_hash = row_a01['sha256'].lower()
        sample_fid = 'A01'

    tmp_dir = Path(tempfile.mkdtemp(prefix='aes128_func_check_'))
    try:
        for sub in ('bin', 'dataset', 'encrypted', 'ground_truth', 'recovered', 'results', 'scripts'):
            (tmp_dir / sub).mkdir()
        os.symlink(enc_bin, tmp_dir / 'bin' / 'encrypt')
        os.symlink(rec_bin, tmp_dir / 'bin' / 'recover')
        shutil.copy2(exp_py, tmp_dir / 'scripts' / 'experiment.py')
        if rec_batch_py.is_file():
            shutil.copy2(rec_batch_py, tmp_dir / 'scripts' / 'recover_batch.py')

        # Buat manifest mini 1 baris untuk sandbox uji.
        with (tmp_dir / 'dataset' / 'dataset_manifest.csv').open('w', newline='', encoding='utf-8') as f:
            w = csv.DictWriter(f, fieldnames=['file_id', 'size_group', 'relative_path', 'file_size_bytes', 'sha256'])
            w.writeheader()
            w.writerow({
                'file_id': sample_fid,
                'size_group': sample_fid[0],
                'relative_path': f'A_100KB-500KB/{sample_fid}.pdf',
                'file_size_bytes': sample_size,
                'sha256': sample_hash,
            })

        trial1 = f'{sample_fid}_R01'
        trial2 = f'{sample_fid}_R02'
        enc1 = tmp_dir / 'encrypted' / f'{trial1}.enc'
        gt1 = tmp_dir / 'ground_truth' / f'{trial1}.json'
        enc2 = tmp_dir / 'encrypted' / f'{trial2}.enc'
        gt2 = tmp_dir / 'ground_truth' / f'{trial2}.json'

        # 1. Uji encrypt + keutuhan PDF asli + panjang ciphertext + anti-overwrite + IV CSPRNG berbeda.
        hash_before = sha256(sample_pdf)
        p1 = subprocess.run([str(enc_bin), str(sample_pdf), str(enc1), str(gt1), trial1], capture_output=True, text=True)
        check(p1.returncode == 0, 'bin/encrypt berhasil pada percobaan 1', p1.stdout.strip())
        check(sha256(sample_pdf) == hash_before, 'PDF asli tidak termodifikasi setelah enkripsi')

        p_dup = subprocess.run([str(enc_bin), str(sample_pdf), str(enc1), str(gt1), trial1], capture_output=True, text=True)
        check(p_dup.returncode != 0, 'bin/encrypt menolak menimpa output yang sudah ada (O_EXCL)')

        p2 = subprocess.run([str(enc_bin), str(sample_pdf), str(enc2), str(gt2), trial2], capture_output=True, text=True)
        check(p2.returncode == 0, 'bin/encrypt berhasil pada percobaan 2')

        gt1_data = json.loads(gt1.read_text(encoding='utf-8'))
        gt2_data = json.loads(gt2.read_text(encoding='utf-8'))
        expected_enc_len = 16 + (sample_size // 16 + 1) * 16
        check(enc1.stat().st_size == expected_enc_len, 'Ukuran ciphertext sesuai IV(16) + PKCS#7', f'{expected_enc_len} byte')
        check(gt1_data['iv_hex'] != gt2_data['iv_hex'], 'IV CSPRNG berbeda antar percobaan')

        # 2. Uji recover langsung + experiment.py + resume idempoten.
        rec1_pdf = tmp_dir / 'recovered' / f'{trial1}.pdf'
        r1 = subprocess.run([str(rec_bin), str(enc1), str(rec1_pdf), trial1], capture_output=True, text=True)
        check(r1.returncode == 0, 'bin/recover berhasil tanpa input ground truth')
        r1_json = json.loads(r1.stdout)
        check(r1_json['schema_version'] == 1 and r1_json['exhaustive_candidates_tested'] == 3601,
              'Output JSON bin/recover valid (aktual & 3.601 kandidat menyeluruh)',
              f"rec={r1_json['recovery_time_ms']:.2f}ms, exh={r1_json['exhaustive_time_ms']:.2f}ms")
        check(r1_json['pdf_readable'] is True and rec1_pdf.is_file(), 'PDF hasil pemulihan terbaca oleh pdfinfo')

        res1_file = tmp_dir / 'results' / f'{trial1}_result.json'
        res1_file.write_text(r1.stdout, encoding='utf-8')
        e1 = subprocess.run(
            [sys.executable, str(tmp_dir / 'scripts' / 'experiment.py'),
             '--root', str(tmp_dir), '--result', str(res1_file), '--pdf', str(rec1_pdf)],
            capture_output=True, text=True,
        )
        check(e1.returncode == 0, 'experiment.py memvalidasi dan mencatat ke CSV')

        # Cek isi baris CSV.
        csv_path = tmp_dir / 'results' / 'raw_experiment_data.csv'
        with csv_path.open(newline='', encoding='utf-8-sig') as f:
            recorded = list(csv.DictReader(f))
        check(len(recorded) == 1, 'Tepat 1 baris tercatat di CSV sementara')
        check(recorded[0]['pdf_readable'] == '1' and recorded[0]['key_match'] == '1' and recorded[0]['hash_match'] == '1',
              'Validasi independen cocok (pdf_readable=1, key_match=1, hash_match=1)')

        # Uji idempotensi resume di experiment.py.
        e1_again = subprocess.run(
            [sys.executable, str(tmp_dir / 'scripts' / 'experiment.py'),
             '--root', str(tmp_dir), '--result', str(res1_file), '--pdf', str(rec1_pdf)],
            capture_output=True, text=True,
        )
        check(e1_again.returncode == 0 and 'sudah tercatat' in e1_again.stdout,
              'Resume experiment.py melewati percobaan yang sudah tercatat')

        # 3. Uji recover_batch.py untuk trial2 (sekaligus verifikasi trial1 dilewati).
        if rec_batch_py.is_file():
            rb = subprocess.run(
                [sys.executable, str(tmp_dir / 'scripts' / 'recover_batch.py'),
                 '--root', str(tmp_dir), '--yes'],
                capture_output=True, text=True,
            )
            check(rb.returncode == 0, 'recover_batch.py berhasil menjalankan trial tersisa & resume', rb.stdout.strip().splitlines()[-1])
            with csv_path.open(newline='', encoding='utf-8-sig') as f:
                recorded2 = list(csv.DictReader(f))
            check(len(recorded2) == 2, 'CSV sementara berisi 2 percobaan lengkap setelah recover_batch.py')
            check(not (tmp_dir / 'recovered' / f'{trial2}.pdf').exists(),
                  'recover_batch.py membersihkan PDF sementara setelah tercatat sah')

        print('\nSEMUA PEMERIKSAAN FUNGSIONAL LULUS. Direktori utama tidak tersentuh.')
    finally:
        if args.keep_temp:
            print(f'Direktori sementara dipertahankan: {tmp_dir}')
        else:
            shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == '__main__':
    try:
        main()
    except (AssertionError, Exception) as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)