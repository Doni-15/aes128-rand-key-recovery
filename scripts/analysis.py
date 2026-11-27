#!/usr/bin/env python3
"""Descriptive statistical analysis, summary tables, and 4 planned paper figures."""
import argparse
import sys
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

REQUIRED_COLUMNS = [
    'trial_id', 'file_id', 'file_size_bytes', 'size_group', 'iteration',
    'key_generation_time', 'last_modified', 'time_difference_sec',
    'candidates_tested', 'recovery_time_ms', 'exhaustive_time_ms',
    'pdf_readable', 'key_match', 'hash_match',
]
GROUPS = ['A', 'B', 'C', 'D', 'E']
GROUP_LABELS = {
    'A': 'A (100 KB–<500 KB)',
    'B': 'B (500 KB–<1 MB)',
    'C': 'C (1 MB–<5 MB)',
    'D': 'D (5 MB–<10 MB)',
    'E': 'E (10 MB–20 MB)',
}
EXHAUSTIVE_CANDIDATES = 3601


def safe_stat(series: pd.Series, fn: str) -> float:
    if len(series) == 0:
        return float('nan')
    if fn == 'min':
        return float(series.min())
    if fn == 'max':
        return float(series.max())
    if fn == 'mean':
        return float(series.mean())
    if fn == 'median':
        return float(series.median())
    if fn == 'std':
        return float(series.std(ddof=1)) if len(series) > 1 else 0.0
    raise ValueError(fn)


def summarize_subset(df: pd.DataFrame, label: str) -> dict:
    n = len(df)
    succ = df[df['key_match'] == 1]
    fail = df[df['key_match'] == 0]
    key_rate = (len(succ) / n * 100.0) if n else float('nan')
    hash_rate = (df['hash_match'].sum() / n * 100.0) if n else float('nan')
    read_rate = (df['pdf_readable'].sum() / n * 100.0) if n else float('nan')

    act_valid = succ[succ['recovery_time_ms'] > 0]
    exh_valid = df[df['exhaustive_time_ms'] > 0]
    act_tp = act_valid['candidates_tested'] / (act_valid['recovery_time_ms'] / 1000.0)
    exh_tp = EXHAUSTIVE_CANDIDATES / (exh_valid['exhaustive_time_ms'] / 1000.0)

    return {
        'group': label,
        'n_trials': n,
        'n_unique_seeds': int(df['key_generation_time'].nunique()),
        'n_key_match': int(len(succ)),
        'n_key_fail': int(len(fail)),
        'key_recovery_pct': key_rate,
        'file_recovery_pct': hash_rate,
        'pdf_readable_pct': read_rate,
        'rec_ms_min_succ': safe_stat(succ['recovery_time_ms'], 'min'),
        'rec_ms_max_succ': safe_stat(succ['recovery_time_ms'], 'max'),
        'rec_ms_mean_succ': safe_stat(succ['recovery_time_ms'], 'mean'),
        'rec_ms_median_succ': safe_stat(succ['recovery_time_ms'], 'median'),
        'rec_ms_std_succ': safe_stat(succ['recovery_time_ms'], 'std'),
        'rec_ms_mean_fail': safe_stat(fail['recovery_time_ms'], 'mean'),
        'exh_ms_min': safe_stat(df['exhaustive_time_ms'], 'min'),
        'exh_ms_max': safe_stat(df['exhaustive_time_ms'], 'max'),
        'exh_ms_mean': safe_stat(df['exhaustive_time_ms'], 'mean'),
        'exh_ms_median': safe_stat(df['exhaustive_time_ms'], 'median'),
        'exh_ms_std': safe_stat(df['exhaustive_time_ms'], 'std'),
        'cand_min': safe_stat(df['candidates_tested'], 'min'),
        'cand_max': safe_stat(df['candidates_tested'], 'max'),
        'cand_mean': safe_stat(df['candidates_tested'], 'mean'),
        'cand_median': safe_stat(df['candidates_tested'], 'median'),
        'tdiff_min': safe_stat(df['time_difference_sec'], 'min'),
        'tdiff_max': safe_stat(df['time_difference_sec'], 'max'),
        'tdiff_mean': safe_stat(df['time_difference_sec'], 'mean'),
        'tdiff_median': safe_stat(df['time_difference_sec'], 'median'),
        'actual_throughput_mean_cps': safe_stat(act_tp, 'mean'),
        'actual_throughput_median_cps': safe_stat(act_tp, 'median'),
        'exhaustive_throughput_mean_cps': safe_stat(exh_tp, 'mean'),
        'exhaustive_throughput_median_cps': safe_stat(exh_tp, 'median'),
    }


def fmt(val: float, digits: int = 2) -> str:
    if pd.isna(val):
        return '—'
    return f'{val:.{digits}f}'


def write_markdown_report(summary_df: pd.DataFrame, mismatches: pd.DataFrame, total_rows: int, unique_seeds: int, out_path: Path) -> None:
    lines = [
        '# Ringkasan Statistik Deskriptif Eksperimen AES-128 CBC',
        '',
        f'- **Jumlah percobaan sah terbaca:** {total_rows} / 3.000',
        f'- **Jumlah seed waktu (`key_generation_time`) unik:** {unique_seeds}',
        '- **Konvensi standar deviasi:** standar deviasi sampel (`ddof=1`).',
        '- **Pemisahan durasi:** statistik `recovery_time_ms` di tabel utama dihitung dari percobaan berhasil (`key_match = 1`); percobaan gagal tetap dihitung pada penyebut tingkat keberhasilan.',
        f'- **Ketidaksesuaian indikator (`pdf_readable`, `key_match`, `hash_match`):** {len(mismatches)} baris.',
        '',
        '## Tabel 1. Ringkasan Utama per Kelompok Ukuran',
        '',
        '| Kelompok | Percobaan | Seed Unik | Key Recovery (%) | File Recovery (%) | Mean Recovery Time (ms) | Median Recovery Time (ms) | Mean Exhaustive Time (ms) |',
        '|---|---:|---:|---:|---:|---:|---:|---:|',
    ]
    for _, r in summary_df.iterrows():
        lines.append(
            f"| {r['group']} | {int(r['n_trials'])} | {int(r['n_unique_seeds'])} | {fmt(r['key_recovery_pct'])} | {fmt(r['file_recovery_pct'])} "
            f"| {fmt(r['rec_ms_mean_succ'])} | {fmt(r['rec_ms_median_succ'])} | {fmt(r['exh_ms_mean'])} |"
        )

    lines += [
        '',
        '## Tabel 2. Usaha Pencarian, Selisih Waktu, dan Throughput',
        '',
        '| Kelompok | Kandidat (Min / Med / Mean / Maks) | Selisih Waktu Detik (Min / Med / Maks) | Exhaustive Time SD (ms) | Mean Exhaustive Throughput (kandidat/dtk) |',
        '|---|---|---|---|---:|',
    ]
    for _, r in summary_df.iterrows():
        cand_str = f"{fmt(r['cand_min'], 0)} / {fmt(r['cand_median'], 1)} / {fmt(r['cand_mean'], 2)} / {fmt(r['cand_max'], 0)}"
        td_str = f"{fmt(r['tdiff_min'], 0)} / {fmt(r['tdiff_median'], 1)} / {fmt(r['tdiff_max'], 0)}"
        lines.append(
            f"| {r['group']} | {cand_str} | {td_str} | {fmt(r['exh_ms_std'])} | {fmt(r['exhaustive_throughput_mean_cps'], 1)} |"
        )

    if len(mismatches) > 0:
        lines += ['', '## Catatan Ketidaksesuaian Indikator Validasi', '']
        for _, m in mismatches.head(20).iterrows():
            lines.append(
                f"- `{m['trial_id']}`: pdf_readable={m['pdf_readable']}, key_match={m['key_match']}, hash_match={m['hash_match']}"
            )

    out_path.write_text('\n'.join(lines) + '\n', encoding='utf-8')


def make_figures(df: pd.DataFrame, summary_df: pd.DataFrame, fig_dir: Path) -> None:
    fig_dir.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({
        'font.size': 10,
        'axes.titlesize': 12,
        'axes.labelsize': 10,
        'axes.grid': True,
        'grid.alpha': 0.3,
        'figure.dpi': 300,
    })

    grp_df = summary_df[summary_df['group'].isin(GROUPS)].set_index('group').reindex(GROUPS)
    x = np.arange(len(GROUPS))

    # Grafik 1: Bar chart tingkat keberhasilan per kelompok (legend rapi di atas)
    fig, ax = plt.subplots(figsize=(8.2, 5.0))
    w = 0.36
    b1 = ax.bar(x - w / 2, grp_df['key_recovery_pct'].fillna(0), width=w, label='Key Recovery (key_match)', color='#1f4e79')
    b2 = ax.bar(x + w / 2, grp_df['file_recovery_pct'].fillna(0), width=w, label='File Recovery (hash_match)', color='#4ea72e')
    ax.set_xticks(x)
    ax.set_xticklabels([GROUP_LABELS[g] for g in GROUPS], rotation=12, ha='right')
    ax.set_ylim(0, 118)
    ax.set_ylabel('Tingkat Keberhasilan (%)')
    ax.set_title('Tingkat Keberhasilan Pemulihan per Kelompok Ukuran', pad=28)
    ax.legend(loc='upper center', bbox_to_anchor=(0.5, 1.11), ncol=2, frameon=True)
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(f'{h:.1f}%', (bar.get_x() + bar.get_width() / 2, h),
                        xytext=(0, 3), textcoords='offset points', ha='center', va='bottom', fontsize=8.5)
    fig.tight_layout()
    fig.savefig(fig_dir / 'fig1_success_rate_by_group.png')
    plt.close(fig)

    # Grafik 2: Box plot distribusi waktu pemulihan aktual (percobaan berhasil)
    succ = df[df['key_match'] == 1]
    data_box = [succ.loc[succ['size_group'] == g, 'recovery_time_ms'].values for g in GROUPS]
    fig, ax = plt.subplots(figsize=(8.2, 4.8))
    non_empty = [d if len(d) > 0 else np.array([np.nan]) for d in data_box]
    bp = ax.boxplot(non_empty, tick_labels=[GROUP_LABELS[g] for g in GROUPS], patch_artist=True, showfliers=True)
    for patch in bp['boxes']:
        patch.set_facecolor('#cfe2f3')
        patch.set_edgecolor('#1f4e79')
    ax.set_xticklabels([GROUP_LABELS[g] for g in GROUPS], rotation=12, ha='right')
    ax.set_ylabel('Waktu Pemulihan Aktual (ms)')
    ax.set_title('Distribusi Waktu Pemulihan Aktual per Kelompok (Percobaan Berhasil)')
    fig.tight_layout()
    fig.savefig(fig_dir / 'fig2_recovery_time_boxplot.png')
    plt.close(fig)

    # Grafik 3: Grouped bar chart durasi aktual vs biaya pencarian menyeluruh + label nilai
    act_means = grp_df['rec_ms_mean_succ'].fillna(0).values
    exh_means = grp_df['exh_ms_mean'].fillna(0).values
    fig, ax = plt.subplots(figsize=(8.4, 5.0))
    b1 = ax.bar(x - w / 2, act_means, width=w, label='Mean Recovery Time Aktual (ms)', color='#2b6cb0')
    b2 = ax.bar(x + w / 2, exh_means, width=w, label='Mean Exhaustive Search Time (ms)', color='#dd6b20')
    positive_act = act_means[act_means > 0]
    positive_exh = exh_means[exh_means > 0]
    use_log = (len(positive_act) > 0 and len(positive_exh) > 0 and (positive_exh.max() / positive_act.min() >= 20))
    if use_log:
        ax.set_yscale('log')
        ax.set_ylabel('Rata-rata Durasi (ms, skala log)')
    else:
        max_y = max(act_means.max(), exh_means.max(), 1.0)
        ax.set_ylim(0, max_y * 1.18)
        ax.set_ylabel('Rata-rata Durasi (ms)')
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            if h > 0:
                ax.annotate(f'{h:.1f}', (bar.get_x() + bar.get_width() / 2, h),
                            xytext=(0, 3), textcoords='offset points', ha='center', va='bottom', fontsize=8.5)
    ax.set_xticks(x)
    ax.set_xticklabels([GROUP_LABELS[g] for g in GROUPS], rotation=12, ha='right')
    ax.set_title('Perbandingan Durasi Pemulihan Aktual vs Pencarian Menyeluruh')
    ax.legend(frameon=True)
    fig.tight_layout()
    fig.savefig(fig_dir / 'fig3_actual_vs_exhaustive_bar.png')
    plt.close(fig)

    # Grafik 4: Scatter plot bersyarat (sumbu X integer jika variasi kecil)
    fig, ax = plt.subplots(figsize=(8.2, 4.8))
    unique_vals = sorted(df['candidates_tested'].unique().tolist())
    unique_cands = len(unique_vals)
    colors = {'A': '#1f77b4', 'B': '#ff7f0e', 'C': '#2ca02c', 'D': '#d62728', 'E': '#9467bd'}
    for g in GROUPS:
        sub = succ[succ['size_group'] == g]
        if len(sub) > 0:
            ax.scatter(sub['candidates_tested'], sub['recovery_time_ms'],
                       s=18, alpha=0.65, label=f'Kelompok {g}', color=colors[g])
    if unique_cands <= 10:
        ax.set_xticks(unique_vals)
        ax.set_xticklabels([str(int(v)) for v in unique_vals])
        ax.set_xlim(min(unique_vals) - 0.35, max(unique_vals) + 0.35)
    ax.set_xlabel('Jumlah Kandidat Diuji (candidates_tested)')
    ax.set_ylabel('Waktu Pemulihan Aktual (ms)')
    title = 'Hubungan Jumlah Kandidat dengan Waktu Pemulihan Aktual'
    if unique_cands <= 2:
        title += ' (Variasi Kandidat Terbatas)'
        ax.text(0.5, 0.93, f'Catatan: hanya {unique_cands} nilai kandidat unik teramati; tren linier tidak dipaksakan.',
                transform=ax.transAxes, ha='center', va='top', fontsize=8.5,
                bbox=dict(boxstyle='round,pad=0.3', facecolor='#fff3cd', edgecolor='#d39e00'))
    ax.set_title(title)
    ax.legend(frameon=True)
    fig.tight_layout()
    fig.savefig(fig_dir / 'fig4_candidates_vs_recovery_scatter.png')
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, default=Path('results/raw_experiment_data.csv'), help='CSV hasil eksperimen')
    parser.add_argument('--output-dir', type=Path, default=Path('results'), help='Direktori keluaran tabel ringkasan')
    parser.add_argument('--figures-dir', type=Path, default=Path('figures'), help='Direktori keluaran 4 grafik')
    args = parser.parse_args()

    if not args.input.is_file():
        raise FileNotFoundError(f'File CSV hasil belum ditemukan: {args.input}')

    df = pd.read_csv(args.input)
    missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        raise ValueError(f'Kolom CSV tidak lengkap: {missing}')

    if len(df) == 0:
        raise ValueError('CSV hasil masih kosong.')
    if len(df) != 3000:
        print(f'PERINGATAN: CSV berisi {len(df)} baris (target penuh 3.000). Analisis tetap dijalankan.', file=sys.stderr)

    for col in ('file_size_bytes', 'iteration', 'key_generation_time', 'last_modified',
                'time_difference_sec', 'candidates_tested', 'pdf_readable', 'key_match', 'hash_match'):
        df[col] = pd.to_numeric(df[col], errors='raise').astype(int)
    for col in ('recovery_time_ms', 'exhaustive_time_ms'):
        df[col] = pd.to_numeric(df[col], errors='raise').astype(float)

    rows = [summarize_subset(df[df['size_group'] == g], g) for g in GROUPS]
    rows.append(summarize_subset(df, 'Total'))
    summary_df = pd.DataFrame(rows)

    mismatches = df[(df['pdf_readable'] != df['key_match']) | (df['key_match'] != df['hash_match'])]

    args.output_dir.mkdir(parents=True, exist_ok=True)
    summary_csv = args.output_dir / 'summary_by_group.csv'
    summary_md = args.output_dir / 'summary_tables.md'
    summary_df.to_csv(summary_csv, index=False)
    write_markdown_report(summary_df, mismatches, len(df), int(df['key_generation_time'].nunique()), summary_md)
    make_figures(df, summary_df, args.figures_dir)

    print(f'Ringkasan CSV : {summary_csv}')
    print(f'Ringkasan MD  : {summary_md}')
    print(f'Grafik (4 PNG): {args.figures_dir}')


if __name__ == '__main__':
    try:
        main()
    except Exception as e:
        print(f'BERHENTI: {e}', file=sys.stderr)
        sys.exit(1)