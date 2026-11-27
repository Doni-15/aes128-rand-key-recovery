#!/usr/bin/env python3
"""Run the sequential single-thread recovery stage and record validated results."""
import argparse
import csv
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

TOTAL = 3000
TRIAL_RE = re.compile(r'^[A-E](?:0[1-9]|1[0-9]|20)_R(?:0[1-9]|[12][0-9]|30)$')
CSV_FIELDS = [
    'trial_id', 'file_id', 'file_size_bytes', 'size_group', 'iteration',
    'key_generation_time', 'last_modified', 'time_difference_sec',
    'candidates_tested', 'recovery_time_ms', 'exhaustive_time_ms',
    'pdf_readable', 'key_match', 'hash_match',
]
MEASUREMENTS = CSV_FIELDS[8:]


def log(results_dir: Path, name: str, message: str) -> None:
    with (results_dir / name).open('a', encoding='utf-8') as f:
        f.write(f'{datetime.now().astimezone().isoformat()} {message}\n')
        f.flush()
        os.fsync(f.fileno())


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def command_output(args: list[str]) -> str:
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=10)
        return (p.stdout + p.stderr).strip() or f'exit={p.returncode}'
    except (OSError, subprocess.TimeoutExpired) as e:
        return str(e)


def load_completed_ids(csv_path: Path) -> set[str]:
    if not csv_path.exists():
        return set()
    completed = set()
    with csv_path.open(newline='', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != CSV_FIELDS:
            raise ValueError('Kolom CSV results/raw_experiment_data.csv tidak sesuai rancangan.')
        for row in reader:
            tid = row['trial_id']
            if not TRIAL_RE.match(tid or ''):
                raise ValueError(f'ID percobaan tidak valid di CSV: {tid}')
            filled = [bool(row[k]) for k in MEASUREMENTS]
            if any(filled) and not all(filled):
                raise ValueError(f'Pengukuran parsial ditemukan di CSV: {tid}')
            if all(filled):
                completed.add(tid)
    return completed


def discover_pending(enc_dir: Path, truth_dir: Path, completed: set[str]) -> list[str]:
    enc_files = sorted(enc_dir.glob('*.enc'))
    pending = []
    for enc_path in enc_files:
        tid = enc_path.stem
        if not TRIAL_RE.match(tid):
            raise ValueError(f'Berkas ciphertext di luar pola ID percobaan: {enc_path.name}')
        gt_path = truth_dir / f'{tid}.json'
        if not gt_path.is_file():
            raise ValueError(f'Ground truth tidak ditemukan untuk {tid}: {gt_path}')
        if tid not in completed:
            pending.append(tid)
    return pending


def record_environment(root: Path, binary: Path, results_dir: Path) -> None:
    env = [
        f'Root: {root}',
        f'Executable SHA256 (bin/recover): {sha256(binary)}',
        'Mode eksekusi: berurutan, single-thread',
    ]
    cmds = (
        ['uname', '-a'],
        ['lscpu'],
        ['free', '-h'],
        ['getconf', 'GNU_LIBC_VERSION'],
        ['openssl', 'version'],
        [sys.executable, '--version'],
        ['pdfinfo', '-v'],
        ['findmnt', '-T', str(root)],
        ['df', '-h', str(root / 'encrypted'), str(root / 'recovered'), str(results_dir)],
        ['powerprofilesctl', 'get'],
    )
    for args in cmds:
        env.append('$ ' + ' '.join(args) + '\n' + command_output(args))
    log(results_dir, 'recovery_environment.log', '\n' + '\n'.join(env))


def run_batch(args: argparse.Namespace) -> None:
    root = args.root.resolve()
    enc_dir = root / 'encrypted'
    truth_dir = root / 'ground_truth'
    rec_dir = root / 'recovered'
    results_dir = root / 'results'
    csv_path = root / args.output
    binary = root / 'bin' / 'recover'
    recorder = root / 'scripts' / 'experiment.py'

    for folder in (enc_dir, truth_dir, rec_dir, results_dir):
        if not folder.is_dir():
            raise ValueError(f'Direktori tidak ditemukan: {folder}')
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError(f'Binary pemulihan belum siap: {binary}')
    if not recorder.is_file():
        raise ValueError(f'Skrip pencatat tidak ditemukan: {recorder}')
    if not shutil.which('pdfinfo'):
        raise ValueError('pdfinfo tidak ditemukan di PATH. Instal paket poppler.')

    completed = load_completed_ids(csv_path)
    pending = discover_pending(enc_dir, truth_dir, completed)
    total_available = len(completed) + len(pending)

    print(f'Checkpoint terverifikasi : {len(completed)}/{TOTAL}')
    print(f'Siap dipulihkan di disk  : {len(pending)} berkas .enc (total tersedia {total_available}/{TOTAL})')

    if not pending:
        print('Tidak ada percobaan tersisa untuk dipulihkan.')
        return

    if args.limit is not None:
        if args.limit <= 0:
            raise ValueError('--limit harus bilangan bulat positif.')
        pending = pending[:args.limit]
        print(f'Batas sesi aktif         : menjalankan {len(pending)} percobaan pertama.')

    record_environment(root, binary, results_dir)

    if not args.yes:
        print('Pastikan charger terhubung, profil daya tetap, aplikasi berat ditutup, dan sleep otomatis dinonaktifkan.')
        if input('Mulai/lanjutkan pemulihan? Ketik YA: ').strip() != 'YA':
            print('Tidak ada pemulihan baru dijalankan.')
            return

    done_count = len(completed)
    for tid in pending:
        enc_path = enc_dir / f'{tid}.enc'
        pdf_path = rec_dir / f'{tid}.pdf'
        if pdf_path.exists():
            raise ValueError(f'Sisa file lama ditemukan sebelum pemulihan: {pdf_path}. Periksa lalu pindahkan/hapus dulu.')

        proc = subprocess.run(
            [str(binary), str(enc_path), str(pdf_path), tid],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f'{tid}: bin/recover gagal (exit={proc.returncode}); stderr={proc.stderr.strip()}')

        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError as e:
            raise RuntimeError(f'{tid}: stdout bin/recover bukan JSON valid: {e}') from e

        fd, tmp_json = tempfile.mkstemp(prefix=f'.result-{tid}-', suffix='.json', dir=results_dir)
        tmp_json_path = Path(tmp_json)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(payload, f)
                f.flush()
                os.fsync(f.fileno())

            rec_cmd = [
                sys.executable, str(recorder),
                '--root', str(root),
                '--output', str(args.output),
                '--result', str(tmp_json_path),
            ]
            if payload.get('pdf_readable'):
                rec_cmd.extend(['--pdf', str(pdf_path)])

            rec_proc = subprocess.run(rec_cmd, capture_output=True, text=True)
            if rec_proc.returncode != 0:
                raise RuntimeError(
                    f'{tid}: experiment.py gagal (exit={rec_proc.returncode}); '
                    f'{rec_proc.stdout.strip()} {rec_proc.stderr.strip()}'
                )
        finally:
            tmp_json_path.unlink(missing_ok=True)

        # Hapus berkas sementara hanya setelah hasil sah tercatat dan fsync di CSV.
        if pdf_path.exists() and not args.keep_recovered:
            pdf_path.unlink()
        if args.delete_enc and enc_path.exists():
            enc_path.unlink()

        done_count += 1
        summary = (
            f"{done_count}/{TOTAL} {tid} OK "
            f"readable={payload.get('pdf_readable')} "
            f"tested={payload.get('candidates_tested')} "
            f"rec_ms={payload.get('recovery_time_ms'):.3f} "
            f"exh_ms={payload.get('exhaustive_time_ms'):.3f}"
        )
        log(results_dir, 'recovery_progress.log', summary)
        print(f'[{summary}]', flush=True)

    print(f'Sesi selesai. Total tercatat di CSV: {done_count}/{TOTAL}.', flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path.cwd(), help='Direktori root aes128-research')
    parser.add_argument('--output', type=Path, default=Path('results/raw_experiment_data.csv'), help='Path CSV hasil relatif terhadap root')
    parser.add_argument('--limit', type=int, default=None, help='Batasi jumlah percobaan pada sesi ini (opsional)')
    parser.add_argument('--delete-enc', action='store_true', help='Hapus berkas .enc setelah hasil sah tercatat di CSV')
    parser.add_argument('--keep-recovered', action='store_true', help='Pertahankan berkas PDF hasil pemulihan di recovered/')
    parser.add_argument('--yes', action='store_true', help='Lewati konfirmasi interaktif YA')
    args = parser.parse_args()

    results_dir = args.root.resolve() / 'results'
    if not results_dir.is_dir():
        raise ValueError(f'Direktori results tidak ditemukan: {results_dir}')

    with (results_dir / 'recovery.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Tahap pemulihan lain sedang berjalan.')
        run_batch(args)


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as e:
        msg = f'{type(e).__name__}: {e}'
        res_dir = Path.cwd() / 'results'
        if res_dir.is_dir():
            log(res_dir, 'recovery_errors.log', msg)
        print(f'BERHENTI: {msg}', file=sys.stderr)
        sys.exit(1)