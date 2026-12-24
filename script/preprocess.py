import hashlib
import json
import os
import re
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

LABEL_COL = "Label"
BINARY_COL = "is_attack"
SEED = 42

RAW_DIR = Path(os.environ.get("NETGUARD_RAW", "data/raw"))
OUT_DIR = Path("data/processed")
VAL_SIZE = 0.15
TEST_SIZE = 0.15


def clean_label(s: str) -> str:
    # "Web Attack \x96 Brute Force" -> "Web Attack - Brute Force"
    return re.sub(r"[^\x20-\x7E]+", "-", str(s)).strip()


def load_and_combine(raw_dir: Path) -> pd.DataFrame:
    files = sorted(raw_dir.glob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No CSV files found in {raw_dir.resolve()}")

    frames = []
    for f in files:
        df = pd.read_csv(f, encoding="latin-1", low_memory=False)
        df.columns = df.columns.str.strip()
        if LABEL_COL not in df.columns:
            raise KeyError(f"'{LABEL_COL}' column missing in {f.name}")
        df[LABEL_COL] = df[LABEL_COL].map(clean_label)
        feats = [c for c in df.columns if c != LABEL_COL]
        df[feats] = df[feats].apply(pd.to_numeric, errors="coerce").astype("float32")
        frames.append(df)
        print(f"  loaded {f.name}: {df.shape}")

    cols = [tuple(df.columns) for df in frames]
    if len(set(cols)) != 1:
        raise ValueError("Schemas differ between files, cannot concatenate")

    return pd.concat(frames, ignore_index=True)


def clean(data: pd.DataFrame, report: dict) -> pd.DataFrame:
    report["rows_raw"] = len(data)

    # NaN / inf -> drop those rows (mostly Flow Bytes/s and Flow Packets/s)
    feats = [c for c in data.columns if c != LABEL_COL]
    data[feats] = data[feats].replace([np.inf, -np.inf], np.nan)
    before = len(data)
    data = data.dropna(subset=feats)
    report["rows_dropped_nan_inf"] = before - len(data)

    # Duplicate rows (features + label)
    before = len(data)
    data = data.drop_duplicates()
    report["rows_dropped_duplicates"] = before - len(data)

    # Constant columns
    feats = [c for c in data.columns if c != LABEL_COL]
    nunique = data[feats].nunique()
    constant = nunique[nunique <= 1].index.tolist()
    data = data.drop(columns=constant)
    report["constant_columns_dropped"] = constant

    # Identical columns (hash each column to avoid slow .T.duplicated())
    feats = [c for c in data.columns if c != LABEL_COL]
    seen: dict[str, str] = {}
    dup_col_names: list[str] = []
    for c in feats:
        arr = data[c].to_numpy()
        key = hashlib.md5(arr.tobytes()).hexdigest()
        if key in seen and np.array_equal(arr, data[seen[key]].to_numpy()):
            dup_col_names.append(c)
        else:
            seen.setdefault(key, c)
    data = data.drop(columns=dup_col_names)
    report["duplicate_columns_dropped"] = dup_col_names

    report["rows_clean"] = len(data)
    report["n_features"] = len([c for c in data.columns if c != LABEL_COL])
    return data.reset_index(drop=True)


def add_binary_target(data: pd.DataFrame) -> pd.DataFrame:
    data[BINARY_COL] = (data[LABEL_COL] != "BENIGN").astype("int8")
    return data


def split(data: pd.DataFrame, val_size: float, test_size: float, report: dict):
    """Stratified split on the multiclass label so binary and multiclass stay balanced.
    Falls back to the binary target if some class is too small to stratify."""
    counts = data[LABEL_COL].value_counts()
    strat_col = LABEL_COL if counts.min() >= 3 else BINARY_COL
    report["stratified_on"] = strat_col
    if strat_col == BINARY_COL:
        report["note"] = (
            f"Classes too small to stratify on label: {counts[counts < 3].to_dict()}"
        )

    train_val, test = train_test_split(
        data, test_size=test_size, stratify=data[strat_col], random_state=SEED
    )
    rel_val = val_size / (1 - test_size)
    train, val = train_test_split(
        train_val, test_size=rel_val, stratify=train_val[strat_col], random_state=SEED
    )
    return (
        train.reset_index(drop=True),
        val.reset_index(drop=True),
        test.reset_index(drop=True),
    )


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    report: dict = {}

    print(f"Using raw directory: {RAW_DIR.resolve()}")
    data = load_and_combine(RAW_DIR)
    data = clean(data, report)
    data = add_binary_target(data)
    train, val, test = split(data, VAL_SIZE, TEST_SIZE, report)

    for name, df in (("train", train), ("val", val), ("test", test)):
        df.to_csv(OUT_DIR / f"{name}.csv", index=False)
        report[f"{name}_rows"] = len(df)
        report[f"{name}_attack_pct"] = round(float(df[BINARY_COL].mean() * 100), 3)
        report[f"{name}_labels"] = df[LABEL_COL].value_counts().to_dict()
        print(f"  {name}: {df.shape}  attack={df[BINARY_COL].mean():.2%}")

    (OUT_DIR / "preprocessing_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(f"Done. Output in {OUT_DIR.resolve()}")


if __name__ == "__main__":
    main()
