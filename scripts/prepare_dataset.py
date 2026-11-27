#!/usr/bin/env python3
"""Collect 100 distinct, unencrypted public PDFs from Wikimedia Commons."""
import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

API = 'https://commons.wikimedia.org/w/api.php'
GROUPS = {
    'A': (100_000, 499_999, 'A_100KB-500KB'),
    'B': (500_000, 999_999, 'B_500KB-1MB'),
    'C': (1_000_000, 4_999_999, 'C_1MB-5MB'),
    'D': (5_000_000, 9_999_999, 'D_5MB-10MB'),
    'E': (10_000_000, 20_000_000, 'E_10MB-20MB'),
}
QUOTA = 20
FIELDS = ['file_id', 'size_group', 'relative_path', 'file_size_bytes', 'sha256',
          'original_title', 'source_page', 'download_url', 'license', 'license_url',
          'artist', 'retrieved_utc']


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def valid_pdf(path):
    with path.open('rb') as f:
        if b'%PDF-' not in f.read(1024):
            return False
    try:
        p = subprocess.run(['pdfinfo', str(path)], capture_output=True, text=True,
                           errors='replace', timeout=60,
                           env={**os.environ, 'LC_ALL': 'C'})
    except subprocess.TimeoutExpired:
        return False
    return (p.returncode == 0 and not p.stderr.strip() and
            bool(re.search(r'^Encrypted:\s+no\s*$', p.stdout, re.M)) and
            bool(re.search(r'^Pages:\s+[1-9]\d*\s*$', p.stdout, re.M)))


class Client:
    def __init__(self, contact):
        self.agent = f'PDFResearchDataset/1.0 ({contact})'

    def get(self, url, limit):
        for attempt in range(4):
            print(f'  Menghubungi {urlparse(url).hostname} (percobaan {attempt + 1}/4)...', flush=True)
            time.sleep(2)
            try:
                with urlopen(Request(url, headers={'User-Agent': self.agent}), timeout=90) as r:
                    if urlparse(r.geturl()).hostname not in {'commons.wikimedia.org', 'upload.wikimedia.org'}:
                        raise RuntimeError('Redirect di luar domain Wikimedia yang diizinkan')
                    data = r.read(limit + 1)
                    if len(data) > limit:
                        raise ValueError('Respons melebihi batas ukuran')
                    print(f'  Respons diterima: {len(data):,} byte', flush=True)
                    return data
            except HTTPError as e:
                print(f'  HTTP {e.code}: {e.reason}', file=sys.stderr, flush=True)
                if e.code not in {429, 500, 502, 503, 504} or attempt == 3:
                    raise
                retry = e.headers.get('Retry-After', '')
                time.sleep(max(10 * 2**attempt, int(retry) if retry.isdigit() else 0))
            except (URLError, TimeoutError) as e:
                print(f'  Gangguan koneksi: {e}', file=sys.stderr, flush=True)
                if attempt == 3:
                    raise
                time.sleep(10 * 2**attempt)

    def pages(self, low, high):
        # Local checks below enforce exact inclusive byte boundaries.
        params = {'action': 'query', 'format': 'json', 'formatversion': '2',
                  'generator': 'search', 'gsrnamespace': '6', 'gsrlimit': '50',
                  'gsrsearch': f'filemime:pdf filesize:>{low-1} filesize:<{high+1}',
                  'prop': 'imageinfo', 'iiprop': 'url|size|mime|extmetadata',
                  'iiextmetadatafilter': 'LicenseShortName|LicenseUrl|Artist',
                  'maxlag': '5'}
        continuation = {}
        while True:
            print('  Meminta daftar PDF dari API Wikimedia...', flush=True)
            data = json.loads(self.get(API + '?' + urlencode(params | continuation), 16_000_000))
            if 'error' in data:
                raise RuntimeError(f"API Wikimedia: {data['error']}")
            pages = data.get('query', {}).get('pages', [])
            print(f'  Kandidat pada halaman API: {len(pages)}', flush=True)
            yield from sorted(pages, key=lambda p: (p.get('index', 0), p.get('pageid', 0)))
            continuation = data.get('continue')
            if not continuation:
                break


def save_manifest(root, rows):
    temp = root / '.manifest.tmp'
    with temp.open('w', encoding='utf-8', newline='') as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp, root / 'dataset_manifest.csv')


def load_manifest(root):
    path = root / 'dataset_manifest.csv'
    if not path.exists():
        return []
    with path.open(encoding='utf-8', newline='') as f:
        rows = list(csv.DictReader(f))
    counts = Counter()
    hashes = set()
    for r in rows:
        g = r['size_group']
        low, high, folder = GROUPS[g]
        counts[g] += 1
        p = root / r['relative_path']
        expected = Path(folder) / f"{r['file_id']}.pdf"
        if Path(r['relative_path']) != expected or r['file_id'] != f'{g}{counts[g]:02d}':
            raise RuntimeError('Manifest: ID atau lokasi tidak sesuai')
        if (counts[g] > QUOTA or not p.is_file() or
                p.stat().st_size != int(r['file_size_bytes']) or
                not low <= p.stat().st_size <= high or
                sha256(p) != r['sha256'] or r['sha256'] in hashes or not valid_pdf(p)):
            raise RuntimeError(f'Manifest atau PDF tidak valid: {p}')
        hashes.add(r['sha256'])
    return rows


def collect(root, contact):
    print(f'Memulai pengumpulan dataset: {root}', flush=True)
    root.mkdir(parents=True, exist_ok=True)
    print('Memeriksa manifest dan PDF yang sudah tersimpan...', flush=True)
    rows = load_manifest(root)
    print(f'PDF yang sudah valid: {len(rows)}/100', flush=True)
    counts = Counter(r['size_group'] for r in rows)
    hashes = {r['sha256'] for r in rows}
    urls = {r['download_url'] for r in rows}
    tracked = {r['relative_path'] for r in rows}
    for _, _, folder in GROUPS.values():
        (root / folder).mkdir(exist_ok=True)
        for p in (root / folder).glob('*.pdf'):
            if str(p.relative_to(root)) not in tracked:
                raise RuntimeError(f'PDF di luar manifest: {p}. Pindahkan dulu agar tidak tertimpa.')
    save_manifest(root, rows)
    client = Client(contact)
    temp = root / '.download.part'
    for group, (low, high, folder) in GROUPS.items():
        if counts[group] >= QUOTA:
            continue
        print(f'\nKelompok {group}: {low:,}–{high:,} byte | {counts[group]}/20', flush=True)
        for page in client.pages(low, high):
            if counts[group] >= QUOTA:
                break
            info = (page.get('imageinfo') or [{}])[0]
            url = info.get('url', '')
            size = info.get('size', 0)
            if (info.get('mime') != 'application/pdf' or not low <= size <= high
                    or url in urls or urlparse(url).hostname != 'upload.wikimedia.org'):
                continue
            meta = info.get('extmetadata', {})
            def val(k):
                return meta.get(k, {}).get('value', '')
            license_name = val('LicenseShortName')
            # Accept common free licenses/public-domain labels only.
            if not re.match(r'^(?:Public domain\b|PD\b|CC0\b|CC BY(?:-SA)?\s)', license_name, re.I):
                continue
            try:
                print(f'  Mengunduh: {page.get("title", url)}', flush=True)
                temp.write_bytes(client.get(url, high))
                print('  Memeriksa ukuran dan validitas PDF...', flush=True)
                actual = temp.stat().st_size
                if actual != size or not low <= actual <= high or not valid_pdf(temp):
                    print('  Dilewati: ukuran tidak sesuai atau PDF tidak valid.', flush=True)
                    continue
                digest = sha256(temp)
                if digest in hashes:
                    print('  Dilewati: duplikat SHA-256.', flush=True)
                    continue
                file_id = f'{group}{counts[group]+1:02d}'
                relative = Path(folder) / f'{file_id}.pdf'
                dest = root / relative
                row = dict(file_id=file_id, size_group=group, relative_path=str(relative),
                           file_size_bytes=actual, sha256=digest, original_title=page.get('title', ''),
                           source_page=info.get('descriptionurl', ''), download_url=url,
                           license=license_name, license_url=val('LicenseUrl'), artist=val('Artist'),
                           retrieved_utc=datetime.now(timezone.utc).isoformat())
                if dest.exists():
                    raise RuntimeError(f'Menolak menimpa {dest}')
                os.replace(temp, dest)
                try:
                    save_manifest(root, rows + [row])
                except Exception:
                    dest.unlink()
                    raise
                rows.append(row)
                hashes.add(digest)
                urls.add(url)
                counts[group] += 1
                print(f'{file_id}: {actual:,} byte | {len(rows)}/100', flush=True)
            except (HTTPError, URLError, TimeoutError, ValueError) as e:
                if isinstance(e, HTTPError) and e.code in {403, 429}:
                    raise
                print(f'Lewati {page.get("title", url)}: {e}', file=sys.stderr)
            finally:
                temp.unlink(missing_ok=True)
    print('\nRekap:', ', '.join(f'{g}={counts[g]}/20' for g in GROUPS))
    if len(rows) != 100 or any(counts[g] != QUOTA for g in GROUPS):
        print('Dataset belum lengkap. Jangan mulai eksperimen utama.', file=sys.stderr)
        return 1
    print(f'Dataset lengkap: {root / "dataset_manifest.csv"}')
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Path('dataset'))
    parser.add_argument('--contact', required=True, help='Email atau URL kontak Wikimedia untuk User-Agent')
    args = parser.parse_args()
    if not shutil.which('pdfinfo'):
        parser.error('pdfinfo belum tersedia. Instal paket poppler.')
    if not args.contact.strip() or '\n' in args.contact or '\r' in args.contact:
        parser.error('Kontak tidak valid')
    try:
        return collect(args.output.resolve(), args.contact)
    except KeyboardInterrupt:
        print('\nDihentikan. Jalankan kembali perintah yang sama untuk melanjutkan.', file=sys.stderr)
        return 130
    except (OSError, RuntimeError, ValueError, KeyError) as e:
        print(f'Gagal: {e}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
