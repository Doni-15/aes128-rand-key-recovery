#!/usr/bin/env python3
"""Record completed research measurements; never runs encryption or recovery."""
import argparse
import csv
import fcntl
import hashlib
import json
import math
import os
import re
import sys
import tempfile
from pathlib import Path

TOTAL = 3000
FIELDS = ['trial_id', 'file_id', 'file_size_bytes', 'size_group', 'iteration',
          'key_generation_time', 'last_modified', 'time_difference_sec',
          'candidates_tested', 'recovery_time_ms', 'exhaustive_time_ms',
          'pdf_readable', 'key_match', 'hash_match']
MEASUREMENTS = FIELDS[8:]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(path):
    with path.open(encoding='utf-8') as f:
        return json.load(f)


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def valid_id(tid):
    return isinstance(tid, str) and re.fullmatch(r'[A-E](?:0[1-9]|1[0-9]|20)_R(?:0[1-9]|[12][0-9]|30)', tid) is not None


def read_rows(path):
    if not path.exists():
        return {}
    rows = {}
    with path.open(newline='', encoding='utf-8-sig') as f:
        r = csv.DictReader(f)
        require(r.fieldnames == FIELDS, 'Kolom CSV tidak sesuai rancangan.')
        for row in r:
            tid = row['trial_id']
            require(valid_id(tid) and tid not in rows and None not in row and all(v is not None for v in row.values()), 'CSV rusak atau ID duplikat.')
            # A legacy metadata-only file can be filled without counting blank rows.
            filled = [bool(row[k]) for k in MEASUREMENTS]
            require(all(filled) or not any(filled), f'Pengukuran parsial: {tid}')
            rows[tid] = row
    return rows


def save_rows(path, rows):
    fd, tmp = tempfile.mkstemp(prefix='.experiment-', suffix='.csv', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', newline='', encoding='utf-8') as f:
            w = csv.DictWriter(f, fieldnames=FIELDS)
            w.writeheader()
            w.writerows(rows[k] for k in sorted(rows))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def make_row(root, result_path, pdf_path):
    r = read_json(result_path)
    tid = r.get('trial_id')
    require(valid_id(tid), 'ID percobaan tidak valid.')
    fid, rep = tid.split('_R')
    t = read_json(root / 'ground_truth' / (tid + '.json'))
    require(t['trial_id'] == tid, 'ID ground truth berbeda.')
    require(r['schema_version'] == t['schema_version'] == 1, 'Versi skema tidak sesuai.')
    with (root / 'dataset/dataset_manifest.csv').open(newline='', encoding='utf-8-sig') as f:
        items = [m for m in csv.DictReader(f) if m['file_id'] == fid]
    require(len(items) == 1, 'ID PDF tidak unik di manifest.')
    m = items[0]
    require(m['size_group'] == fid[0] and int(m['file_size_bytes']) == t['file_size_bytes'] and m['sha256'].lower() == t['sha256_original'].lower(), 'Ground truth berbeda dari manifest.')
    require(r['last_modified'] == t['last_modified'], 'Mtime berbeda dari ground truth.')
    require(t['time_difference_sec'] == t['last_modified'] - t['key_generation_time'], 'Selisih waktu ground truth tidak konsisten.')
    require(type(r['candidates_tested']) is int and 1 <= r['candidates_tested'] <= 3601 and r['exhaustive_candidates_tested'] == 3601, 'Jumlah kandidat tidak konsisten.')
    for k in ('recovery_time_ms', 'exhaustive_time_ms'):
        v = r[k]
        require(type(v) in (int, float) and math.isfinite(v) and v >= 0, f'Durasi tidak valid: {k}')
    readable = r['pdf_readable']
    require(type(readable) is bool, 'pdf_readable harus boolean.')
    if readable:
        require(pdf_path is not None and pdf_path.is_file(), 'PDF hasil wajib tersedia untuk validasi hash.')
        key = r['recovered_key_hex']
        require(isinstance(key, str) and re.fullmatch(r'[0-9a-fA-F]{32}', key), 'Format kunci hasil tidak valid.')
        key_match = key.lower() == t['key_hex'].lower()
        hash_match = digest(pdf_path) == t['sha256_original'].lower()
    else:
        require(r['recovered_key_hex'] is None and r['recovered_timestamp'] is None, 'Hasil gagal memiliki kunci atau timestamp.')
        require(pdf_path is None or not pdf_path.exists(), 'Hasil gagal memiliki PDF; periksa output lama.')
        key_match = hash_match = False
    values = [tid, fid, t['file_size_bytes'], fid[0], int(rep), t['key_generation_time'], t['last_modified'], t['time_difference_sec'], r['candidates_tested'], f"{r['recovery_time_ms']:.6f}", f"{r['exhaustive_time_ms']:.6f}", int(readable), int(key_match), int(hash_match)]
    return dict(zip(FIELDS, map(str, values)))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, default=Path.cwd())
    p.add_argument('--output', type=Path, default=Path('results/raw_experiment_data.csv'))
    p.add_argument('--result', type=Path, help='JSON hasil percobaan yang sudah selesai')
    p.add_argument('--pdf', type=Path, help='PDF hasil percobaan yang sama, jika ada')
    p.add_argument('--status', action='store_true', help='Hanya tampilkan progress CSV')
    a = p.parse_args()
    if a.status == bool(a.result) or (a.status and a.pdf):
        p.error('Pilih --status atau --result PATH [--pdf PATH].')
    out = a.root / a.output
    out.parent.mkdir(parents=True, exist_ok=True)
    with (out.parent / (out.name + '.lock')).open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        rows = read_rows(out)
        if a.result:
            row = make_row(a.root, a.result, a.pdf)
            tid = row['trial_id']
            old = rows.get(tid)
            if old is not None and all(old[k] for k in MEASUREMENTS):
                require(old == row, f'Hasil berbeda untuk {tid}; data lama dipertahankan.')
                print(f'{tid}: sudah tercatat, tidak diulang.')
            else:
                if old is not None:
                    require(all(old[k] == row[k] for k in FIELDS[:8]), 'Metadata CSV lama berbeda.')
                rows[tid] = row
                save_rows(out, rows)
                print(f'{tid}: hasil dicatat.')
        done = sum(all(row[k] for k in MEASUREMENTS) for row in rows.values())
        print(f'Progress pengukuran: {done}/{TOTAL}; tersisa {TOTAL-done}.')
        print(f'CSV: {out}')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f'BERHENTI: {e}', file=sys.stderr)
        sys.exit(1)
