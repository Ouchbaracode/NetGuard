import json
import re
from pathlib import Path

import matplotlib
import numpy as np
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt

RAW = Path("data/raw")
REPORTS = Path("script/reports")
REPORTS.mkdir(parents=True, exist_ok=True)

LABEL_COL = "Label"
RARE_THRESHOLD = 1_000


def clean_label(s: str) -> str:
    return re.sub(r"[^\x20-\x7E]+", "-", str(s)).strip()


def short_name(path: Path) -> str:
    return path.name.replace(".pcap_ISCX.csv", "").replace(".csv", "")


def main() -> None:
    files = sorted(RAW.glob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No CSV files found in {RAW.resolve()}")

    frames = {}
    file_stats = []

    for f in files:
        df = pd.read_csv(f, encoding="latin-1", low_memory=False)
        df.columns = df.columns.str.strip()
        if LABEL_COL not in df.columns:
            raise KeyError(
                f"'{LABEL_COL}' column not found in {f.name}. Columns: {list(df.columns)[-5:]}"
            )

        df[LABEL_COL] = df[LABEL_COL].map(clean_label)
        feats = [c for c in df.columns if c != LABEL_COL]
        non_numeric_before = [c for c in feats if not pd.api.types.is_numeric_dtype(df[c])]
        df[feats] = df[feats].apply(pd.to_numeric, errors="coerce").astype("float32")

        values = df[feats]
        file_stats.append(
            {
                "file": short_name(f),
                "rows": len(df),
                "cols": df.shape[1],
                "nan_cells": int(values.isna().sum().sum()),
                "inf_cells": int(np.isinf(values).sum().sum()),
                "duplicate_rows": int(df.duplicated().sum()),
                "non_numeric_cols_before_cast": len(non_numeric_before),
                "n_labels": df[LABEL_COL].nunique(),
            }
        )
        frames[short_name(f)] = df

    file_summary = pd.DataFrame(file_stats)

    col_sets = {name: tuple(df.columns) for name, df in frames.items()}
    reference = next(iter(col_sets.values()))
    consistent = all(cols == reference for cols in col_sets.values())
    if not consistent:
        raise SystemExit("Schemas differ across CSV files.")

    data = pd.concat(
        [df.assign(source_file=name) for name, df in frames.items()],
        ignore_index=True,
    )
    data["source_file"] = data["source_file"].astype("category")
    del frames

    features = [c for c in data.columns if c not in (LABEL_COL, "source_file")]

    label_counts = data[LABEL_COL].value_counts()
    label_pct = (label_counts / len(data) * 100).rename("percent")
    label_table = pd.concat([label_counts.rename("count"), label_pct], axis=1)
    by_file = pd.crosstab(data["source_file"], data[LABEL_COL])

    fig, ax = plt.subplots(figsize=(9, 5))
    label_counts.sort_values().plot.barh(ax=ax, logx=True, color="#3b6ea5")
    ax.set_xlabel("rows (log scale)")
    ax.set_title("CIC-IDS2017 - class distribution")
    for i, v in enumerate(label_counts.sort_values().values):
        ax.text(v, i, f" {v:,}", va="center", fontsize=8)
    plt.tight_layout()
    fig.savefig(REPORTS / "label_distribution.png", dpi=150)
    plt.close(fig)

    n_benign = int((data[LABEL_COL] == "BENIGN").sum())
    n_attack = len(data) - n_benign
    rare = label_counts[label_counts < RARE_THRESHOLD]

    nan_per_col = data[features].isna().sum()
    inf_per_col = pd.Series({c: int(np.isinf(data[c].to_numpy()).sum()) for c in features})
    bad_cols = pd.DataFrame({"nan": nan_per_col, "inf": inf_per_col})
    bad_cols = bad_cols[(bad_cols["nan"] > 0) | (bad_cols["inf"] > 0)]

    bad_mask = np.zeros(len(data), dtype=bool)
    for c in features:
        bad_mask |= ~np.isfinite(data[c].to_numpy())

    dup_mask = data.drop(columns="source_file").duplicated()
    n_dup = int(dup_mask.sum())
    dup_by_label = (
        pd.DataFrame(
            {
                "total": label_counts,
                "duplicates": data.loc[dup_mask, LABEL_COL].value_counts(),
            }
        )
        .fillna(0)
        .astype(int)
    )
    dup_by_label["dup_percent"] = dup_by_label["duplicates"] / dup_by_label["total"] * 100

    neg = pd.Series({c: int((data[c].to_numpy() < 0).sum()) for c in features})
    neg = neg[neg > 0].sort_values(ascending=False)

    nunique = data[features].nunique(dropna=True)
    constant_cols = nunique[nunique <= 1].index.tolist()

    file_summary.to_csv(REPORTS / "file_summary.csv", index=False)
    label_table.to_csv(REPORTS / "label_distribution.csv")
    by_file.to_csv(REPORTS / "label_by_file.csv")
    bad_cols.to_csv(REPORTS / "nan_inf_columns.csv")
    dup_by_label.to_csv(REPORTS / "duplicates_by_label.csv")

    summary = {
        "n_files": len(files),
        "total_rows": int(len(data)),
        "n_features": len(features),
        "schema_consistent": bool(consistent),
        "n_classes": int(label_counts.size),
        "benign_rows": n_benign,
        "attack_rows": n_attack,
        "rows_with_nan_or_inf": int(bad_mask.sum()),
        "duplicate_rows": n_dup,
        "constant_columns": constant_cols,
        "columns_with_negative_values": neg.index.tolist(),
        "rare_classes": rare.to_dict(),
    }
    (REPORTS / "inspection_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    print(f"Inspection complete: {summary['total_rows']:,} rows, {summary['n_features']} features.")
    print(f"Reports saved to {REPORTS.resolve()}")


if __name__ == "__main__":
    main()
