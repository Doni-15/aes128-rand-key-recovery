#!/usr/bin/env python3
"""Run the encryption-only stage on the existing local research PDF dataset."""
import argparse
import csv
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from datetime import datetime

ROOT = Path.cwd()
DATA = ROOT / 'dataset'
RESULTS = ROOT / 'results'
ENC = ROOT / 'encrypted'
TRUTH = ROOT / 'ground_truth'
GROUPS = {
    'A': ('A_100KB-500KB', 100000, 499999),
    'B': ('B_500KB-1MB', 500000, 999999),
    'C': ('C_1MB-5MB', 1000000, 4999999),
    'D': ('D_5MB-10MB', 5000000, 9999999),
    'E': ('E_10MB-20MB', 10000000, 20000000),
}
TOTAL = 3000


def log(name, message):
    with (RESULTS / name).open('a', encoding='utf-8') as f:
        f.write(f'{datetime.now().astimezone().isoformat()} {message}\n')
        f.flush()
        os.fsync(f.fileno())


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def command(args):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=10)
        return (p.stdout + p.stderr).strip() or f'exit={p.returncode}'
    except (OSError, subprocess.TimeoutExpired) as e:
        return str(e)


def dataset():
    with (DATA / 'dataset_manifest.csv').open(newline='', encoding='utf-8-sig') as f:
        rows = list(csv.DictReader(f))
    expected = {f'{g}{i:02d}' for g in GROUPS for i in range(1, 21)}
    if len(rows) != 100 or {r['file_id'] for r in rows} != expected:
        raise ValueError('Manifest harus memuat tepat 100 ID yang disepakati.')
    items = []
    hashes = set()
    for r in sorted(rows, key=lambda r: r['file_id']):
        fid = r['file_id']
        folder, lo, hi = GROUPS[fid[0]]
        path = DATA / folder / (fid + '.pdf')
        size = path.stat().st_size
        digest = sha256(path)
        if not lo <= size <= hi or size != int(r['file_size_bytes']) or digest != r['sha256'].lower() or digest in hashes:
            raise ValueError(f'Dataset tidak sesuai manifest: {fid}')
        hashes.add(digest)
        items.append((fid, path, size, digest))
    return items


def valid_pair(trial, size, digest):
    enc = ENC / (trial + '.enc')
    truth = TRUTH / (trial + '.json')
    if not enc.exists() and not truth.exists():
        return None
    if not enc.is_file() or not truth.is_file():
        raise ValueError(f'Pasangan output tidak lengkap: {trial}; tidak ditimpa.')
    with truth.open(encoding='utf-8') as f:
        gt = json.load(f)
    expected = 16 + (size // 16 + 1) * 16
    st = enc.stat()
    if (gt.get('trial_id') != trial or gt.get('file_size_bytes') != size
            or gt.get('sha256_original') != digest or gt.get('encrypted_size_bytes') != expected
            or st.st_size != expected or gt.get('last_modified') != st.st_mtime_ns // 1000000000
            or gt.get('last_modified_nsec') != st.st_mtime_ns % 1000000000):
        raise ValueError(f'Output tidak konsisten: {trial}; tidak ditimpa.')
    return gt


def wait_for_next_slot(last_seed: int | None, delay_sec: float) -> None:
    if delay_sec > 0:
        time.sleep(delay_sec)
    if last_seed is not None and delay_sec >= 1.0:
        while int(time.time()) <= last_seed:
            time.sleep(0.05)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--delay',
        type=float,
        default=0.0,
        help='Jeda tetap (detik) antar percobaan enkripsi (mis. 1.0 untuk menjamin 3.000 seed unik)',
    )
    parser.add_argument('--yes', action='store_true', help='Lewati konfirmasi interaktif YA')
    args = parser.parse_args()
    if args.delay < 0:
        raise ValueError('--delay tidak boleh negatif.')

    for path in (RESULTS, ENC, TRUTH):
        if not path.is_dir():
            raise ValueError(f'Direktori tidak ditemukan: {path}')
    binary = ROOT / 'bin' / 'encrypt'
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError('Jalankan dari root aes128-research; bin/encrypt belum siap.')

    with (RESULTS / 'encryption.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Tahap enkripsi lain sedang berjalan.')
        run(binary, args.delay, args.yes)


def run(binary, delay_sec: float, auto_yes: bool):
    print('Memeriksa 100 PDF dan manifest...', flush=True)
    items = dataset()
    pending = []
    done = 0
    last_seed = None
    expected_names = set()
    for fid, path, size, digest in items:
        for i in range(1, 31):
            trial = f'{fid}_R{i:02d}'
            expected_names.add(trial)
            gt = valid_pair(trial, size, digest)
            if gt is not None:
                done += 1
                last_seed = gt.get('key_generation_time')
            else:
                pending.append((trial, path, size, digest))
    for folder, suffix in ((ENC, '.enc'), (TRUTH, '.json')):
        unexpected = [p.name for p in folder.glob('*' + suffix) if p.stem not in expected_names]
        if unexpected:
            raise ValueError(f'Output di luar daftar percobaan: {folder.name}: {unexpected[:5]}')
    needs = [
        (ENC, sum(16 + (size // 16 + 1) * 16 for _, _, size, _ in pending)),
        (TRUTH, len(pending) * 8192),
        (RESULTS, 100 * 1024 * 1024),
    ]
    by_device = {}
    for path, amount in needs:
        dev = path.stat().st_dev
        old_path, old_amount = by_device.get(dev, (path, 0))
        by_device[dev] = (old_path, old_amount + amount)
    for path, amount in by_device.values():
        free = shutil.disk_usage(path).free
        print(f'Penyimpanan {path.name}: perlu sekitar {amount / 1e9:.2f} GB; tersedia {free / 1e9:.2f} GB', flush=True)
        if free < amount:
            raise ValueError(f'Ruang penyimpanan tidak cukup: {path}')

    env = [
        'Root: ' + str(ROOT),
        'Executable SHA256: ' + sha256(binary),
        'Compiler flags yang digunakan pada pengujian: -std=c17 -O2 -Wall -Wextra -Wpedantic -lcrypto',
        f'Inter-trial delay (sec): {delay_sec:.3f}',
    ]
    for args in (
        ['uname', '-a'], ['lscpu'], ['free', '-h'], ['gcc', '--version'],
        ['getconf', 'GNU_LIBC_VERSION'], ['openssl', 'version'],
        [sys.executable, '--version'], ['pdfinfo', '-v'],
        ['findmnt', '-T', str(ROOT)], ['df', '-h', str(ENC), str(TRUTH), str(RESULTS)],
        ['powerprofilesctl', 'get'],
    ):
        env.append('$ ' + ' '.join(args) + '\n' + command(args))
    log('encryption_environment.log', '\n' + '\n'.join(env))
    print(f'Checkpoint terverifikasi: {done}/{TOTAL}. Jeda antar percobaan: {delay_sec:.2f} detik.', flush=True)
    if not pending:
        print('Tahap enkripsi sudah lengkap.', flush=True)
        return
    if delay_sec > 0:
        est_min = len(pending) * (delay_sec + 0.02) / 60.0
        print(f'Estimasi durasi tahap enkripsi: sekitar {est_min:.1f} menit untuk {len(pending)} percobaan.', flush=True)
    if not auto_yes:
        print('Pastikan charger terhubung, profil daya tetap, aplikasi berat ditutup, dan sleep otomatis dinonaktifkan.')
        if input('Mulai/lanjutkan enkripsi? Ketik YA: ').strip() != 'YA':
            print('Tidak ada enkripsi baru dijalankan.')
            return

    for idx, (trial, path, size, digest) in enumerate(pending):
        if idx > 0 or last_seed is not None:
            wait_for_next_slot(last_seed, delay_sec)
        p = subprocess.run(
            [str(binary), str(path), str(ENC / (trial + '.enc')), str(TRUTH / (trial + '.json')), trial],
            capture_output=True,
            text=True,
        )
        if p.returncode != 0:
            raise RuntimeError(f'{trial}: exit={p.returncode}; {p.stdout.strip()} {p.stderr.strip()}')
        gt = valid_pair(trial, size, digest)
        if gt is None:
            raise RuntimeError(f'{trial}: tidak ada output lengkap.')
        last_seed = gt.get('key_generation_time')
        done += 1
        log('encryption_progress.log', f'{done}/{TOTAL} {trial} OK seed={last_seed}')
        print(f'[{done}/{TOTAL}] {trial} OK (seed={last_seed})', flush=True)
    print(f'Selesai: {done}/{TOTAL} pasangan output.', flush=True)


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as e:
        msg = f'{type(e).__name__}: {e}'
        if RESULTS.is_dir():
            log('encryption_errors.log', msg)
        print('BERHENTI: ' + msg, file=sys.stderr)
        sys.exit(1)