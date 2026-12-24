# NetGuard — Project Progress Report

**Project:** NetGuard — Network Intrusion Detection MLOps Platform  
**Repository:** https://github.com/Ouchbaracode/NetGuard  
**Reference Specification:** `NetGuard_SRS_Technical_Blueprint.pdf` 
**Dataset:** CIC-IDS2017 (8 official flow CSV files, ~884.6 MB raw)  
**Branch:** `dvc-setup`  
**Last Updated:** 2026-12-24  
**Overall Phase:** Week 1 Complete (Data Inspection, Preprocessing & Splits) / Early Week 2 (DVC Versioning & Pipeline Complete)  
**Overall Status:** On track for Data & DVC foundation; ML modeling, MLflow, FastAPI, PostgreSQL, Streamlit, Docker, CI/CD, and Monitoring remain to be built.

---

## 1. Executive Summary

NetGuard is an educational, locally deployed binary Network Intrusion Detection System (NIDS) that classifies CIC-IDS2017 network-flow records as `BENIGN` or `ATTACK` while demonstrating an end-to-end MLOps lifecycle (DVC, MLflow, FastAPI, PostgreSQL, Streamlit, Evidently, Docker Compose, and GitHub Actions).

As of this report, the **data foundation and DVC reproducibility layer** are complete and verified:
- All **8 raw CIC-IDS2017 CSV files** (2,830,743 rows × 78 features + 1 label) have been profiled, validated, and versioned with **DVC**.
- A reproducible **cleaning, binary labeling, and stratified splitting pipeline** (`script/preprocess.py`) produces **2,497,980 clean rows × 63 features** (+ `Label` + `is_attack`) split into `train.csv` (70%), `val.csv` (15%), and `test.csv` (15%).
- Both stages (`inspect_data` and `preprocess`) are wired into **`dvc.yaml`**, locked in **`dvc.lock`**, and pushed to the configured local DVC remote (`C:/Users/p1/Desktop/NetGuard_dvc_storage`).
- The duplicate `script/data/processed/` output (~934 MB) created when running `script/preprocess.ipynb` from `script/` has been consolidated into the canonical top-level `data/processed/` directory.

---

## 2. Current Repository Structure

```text
NetGuard/
├── .dvc/                              # DVC config & local cache (remote: localstorage)
├── .dvcignore                         # DVC ignore rules
├── .gitignore                         # Git ignore (includes PDF blueprint, .venv, caches)
├── .python-version                    # Python 3.11
├── data/
│   ├── .gitignore                     # Ignores /raw (managed by DVC)
│   ├── raw.dvc                        # DVC pointer for 8 CIC-IDS2017 CSVs (884.6 MB)
│   ├── raw/                           # Raw immutable CSVs (tracked by DVC, not Git)
│   └── processed/
│       ├── .gitignore                 # Ignores train.csv, val.csv, test.csv
│       ├── train.csv                  # 1,748,586 rows (654.1 MB, DVC-tracked)
│       ├── val.csv                    # 374,697 rows   (140.1 MB, DVC-tracked)
│       ├── test.csv                   # 374,697 rows   (140.2 MB, DVC-tracked)
│       └── preprocessing_report.json  # DVC metric (cache: false, committed in Git)
├── dvc.yaml                           # Pipeline definition: inspect_data & preprocess
├── dvc.lock                           # Reproducible MD5 hashes for deps/outs/metrics
├── pyproject.toml                     # uv project config (dvc, numpy, pandas, matplotlib, scikit-learn)
├── uv.lock                            # Pinned Python dependency lockfile
├── README.md                          # Empty (to be written)
├── NetGuard_SRS_Technical_Blueprint.pdf  # Ignored in Git; reference specification
├── script/
│   ├── inspect_data.py                # Headless DVC script mirroring inspection notebook
│   ├── netguard_data_inspection.ipynb # Interactive EDA & data inspection notebook
│   ├── preprocess.py                  # Headless DVC script mirroring preprocess notebook
│   ├── preprocess.ipynb               # Interactive preprocessing & splitting notebook
│   └── reports/
│       ├── .gitignore                 # Ignores cached CSV/PNG inspection reports
│       ├── inspection_summary.json    # DVC metric (cache: false, committed in Git)
│       ├── file_summary.csv           # DVC-tracked output
│       ├── label_distribution.csv     # DVC-tracked output
│       ├── label_by_file.csv          # DVC-tracked output
│       ├── nan_inf_columns.csv        # DVC-tracked output
│       ├── duplicates_by_label.csv    # DVC-tracked output
│       └── label_distribution.png     # DVC-tracked output
└── src/
    └── netguard/
        └── __init__.py                # Package placeholder (prints "Hello from netguard!")
```

---

## 3. Technical Results (Measured from Artifacts)

### 3.1 Raw Dataset Inspection (`script/reports/inspection_summary.json`)

| Metric | Value |
|---|---:|
| Raw CSV files | 8 |
| Total raw rows | 2,830,743 |
| Feature columns | 78 (+ 1 `Label` column) |
| Schema consistent across files | `true` |
| Unique classes | 15 |
| `BENIGN` rows | 2,273,097 (80.30%) |
| `ATTACK` rows (combined) | 557,646 (19.70%) |
| Rows with NaN or Inf | 2,867 (0.10%) |
| Duplicate rows (features + label) | 331,200 (11.70%) |
| Constant columns (≤ 1 unique value) | 8 |
| Columns with negative values | 13 |

**Raw files ingested:**
| File | Rows | Columns |
|---|---:|---:|
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | 225,745 | 79 |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | 286,467 | 79 |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | 191,033 | 79 |
| `Monday-WorkingHours.pcap_ISCX.csv` | 529,918 | 79 |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | 288,602 | 79 |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | 170,366 | 79 |
| `Tuesday-WorkingHours.pcap_ISCX.csv` | 445,909 | 79 |
| `Wednesday-workingHours.pcap_ISCX.csv` | 692,703 | 79 |

**Rare classes (< 1,000 rows in raw data):**
- `Web Attack - XSS`: 652
- `Infiltration`: 36
- `Web Attack - Sql Injection`: 21
- `Heartbleed`: 11

### 3.2 Cleaning & Preprocessing (`data/processed/preprocessing_report.json`)

| Step | Rows / Columns Affected |
|---|---:|
| Raw rows loaded | 2,830,743 |
| Dropped rows with `NaN` / `±inf` | −2,867 |
| Dropped duplicate rows (after NaN/inf drop) | −329,896 |
| **Clean rows retained** | **2,497,980** |
| Raw feature columns | 78 |
| Constant columns dropped | −8 |
| Duplicate/identical columns dropped | −7 |
| **Clean feature columns retained** | **63** (+ `Label`, `is_attack` = 65 columns total) |

**Dropped constant columns (8):**
`Bwd PSH Flags`, `Bwd URG Flags`, `Fwd Avg Bytes/Bulk`, `Fwd Avg Packets/Bulk`, `Fwd Avg Bulk Rate`, `Bwd Avg Bytes/Bulk`, `Bwd Avg Packets/Bulk`, `Bwd Avg Bulk Rate`.

**Dropped identical/duplicate columns (7):**
`SYN Flag Count`, `CWE Flag Count`, `Avg Fwd Segment Size`, `Avg Bwd Segment Size`, `Fwd Header Length.1`, `Subflow Fwd Packets`, `Subflow Bwd Packets`.

### 3.3 Train / Validation / Test Splits

- **Strategy:** Stratified random split (`SEED = 42`, 70% / 15% / 15%) on the 15-class `Label` column so both binary and multiclass proportions are preserved.
- **Target encoding:** `is_attack = 1` if `Label != "BENIGN"`, else `0`.

| Split | File | Size | Rows | Columns | Attack % |
|---|---|---:|---:|---:|---:|
| Train | `data/processed/train.csv` | 654.1 MB | 1,748,586 | 65 | 17.043% |
| Validation | `data/processed/val.csv` | 140.1 MB | 374,697 | 65 | 17.043% |
| Test | `data/processed/test.csv` | 140.2 MB | 374,697 | 65 | 17.043% |

**Per-class distribution across splits:**
| Class | Train | Val | Test |
|---|---:|---:|---:|
| `BENIGN` | 1,450,578 | 310,838 | 310,838 |
| `DoS Hulk` | 120,992 | 25,927 | 25,927 |
| `DDoS` | 89,610 | 19,202 | 19,202 |
| `PortScan` | 63,486 | 13,604 | 13,604 |
| `DoS GoldenEye` | 7,198 | 1,542 | 1,542 |
| `FTP-Patator` | 4,151 | 890 | 890 |
| `DoS slowloris` | 3,762 | 806 | 806 |
| `DoS Slowhttptest` | 3,660 | 784 | 784 |
| `SSH-Patator` | 2,253 | 483 | 483 |
| `Bot` | 1,364 | 292 | 292 |
| `Web Attack - Brute Force` | 1,029 | 220 | 221 |
| `Web Attack - XSS` | 456 | 98 | 98 |
| `Infiltration` | 25 | 6 | 5 |
| `Web Attack - Sql Injection` | 15 | 3 | 3 |
| `Heartbleed` | 7 | 2 | 2 |

> **Important Leakage Note (SRS Section 4.5):** The current split is a **stratified random row split**. While duplicate rows were removed prior to splitting, the SRS notes that CIC-IDS2017 exhibits collection-day effects and recommends evaluating a **day-aware / chronological holdout** (or explicitly documenting limitations if a day-separated split is not feasible for all attack classes). Ensure scalers, imputers, encoders, and resampling are fitted **on `train.csv` only**.

---

## 4. DVC Pipeline & Versioning Status

### 4.1 Current DAG (`dvc dag`)

```text
              +--------------+
              | data\raw.dvc |
              +--------------+
              ***            ***
            **                  **
          **                      **
+--------------+              +------------+
| inspect_data |              | preprocess |
+--------------+              +------------+
```

### 4.2 Remote Storage & Sync Status
- **Default remote:** `localstorage` → `C:/Users/p1/Desktop/NetGuard_dvc_storage`
- **Tracked artifacts pushed:**
  - `data/raw` — 8 CSVs + `.dir` metadata (`9 files pushed`, ~884.6 MB)
  - `script/reports/*` — 5 CSVs + 1 PNG (`6 files pushed`)
  - `data/processed/*` — `train.csv`, `val.csv`, `test.csv` (`3 files pushed`, ~934.4 MB)
- **Status:** `dvc status` → `Data and pipelines are up to date.`

> **Team Collaboration Note (SRS Section 11.3):** `.dvc/config` currently points to a local absolute path (`C:/Users/p1/Desktop/NetGuard_dvc_storage`). Before sharing across both team members or GitHub Actions, migrate or add a shared team-accessible remote (e.g., S3, GCS, Azure Blob, Dagshub, or Google Drive) using `--local` overrides for personal paths/credentials.

### 4.3 Planned Pipeline Stages Remaining
```text
data/raw.dvc
 ├── inspect_data   (DONE)
 └── preprocess     (DONE — combines cleaning, binary target, and 70/15/15 split)
      ├── train_model              (NOT STARTED)
      ├── evaluate_model           (NOT STARTED)
      └── write_metrics_and_report (NOT STARTED)
```

---

## 5. Progress vs. SRS Functional Requirements

| ID | Requirement | Priority | Status | Evidence / Notes |
|---|---|---|---|---|
| FR-01 | Ingest selected CIC-IDS2017 CSV files | Must | **Done** | 8 CSVs ingested in `inspect_data.py` & `preprocess.py` |
| FR-02 | Validate required columns, types, labels, invalid values | Must | **Partial** | Checks implemented in scripts; formal Pandera/schema test suite pending |
| FR-03 | Produce documented binary target label | Must | **Done** | `is_attack` (`BENIGN`→`0`, attacks→`1`) in `preprocess.py` |
| FR-04 | Run reproducible preprocessing & training pipeline | Must | **Partial** | Preprocessing & split reproducible via `dvc repro`; training stage pending |
| FR-05 | Track experiments, params, metrics, artifacts in MLflow | Must | **Not Started** | `mlflow` not yet installed or configured |
| FR-06 | Version datasets and pipeline outputs with DVC | Must | **Done** | `data/raw.dvc`, `dvc.yaml`, `dvc.lock`, pushed to `localstorage` |
| FR-07 | Evaluate candidate model against acceptance criteria | Must | **Not Started** | `configs/thresholds.yaml` not yet created |
| FR-08 | Expose prediction API for one flow record (FastAPI) | Must | **Not Started** | No FastAPI app yet |
| FR-09 | Expose batch prediction API with request-size limit | Should | **Not Started** | — |
| FR-10 | Persist prediction history & model metadata (PostgreSQL) | Must | **Not Started** | No DB schema or compose service yet |
| FR-11 | Dashboard showing summaries & recent predictions (Streamlit) | Must | **Not Started** | — |
| FR-12 | Generate data-drift report against reference dataset (Evidently) | Must | **Not Started** | — |
| FR-13 | Run automated tests on pull requests | Must | **Not Started** | No `tests/` or `.github/workflows/ci.yml` |
| FR-14 | Build Docker image through GitHub Actions | Must | **Not Started** | No `Dockerfile` or `.github/workflows/docker-build.yml` |
| FR-15 | Local startup using Docker Compose | Must | **Not Started** | No `docker-compose.yml` |
| FR-16 | Display active model name and version | Should | **Not Started** | — |
| FR-17 | Documented rollback to previous approved model | Should | **Not Started** | — |

---

## 6. Progress vs. SRS Non-Functional Requirements

| ID | Requirement | Status | Notes |
|---|---|---|---|
| NFR-01 | Runs locally via Docker Compose | Not Started | Planned for Week 3 |
| NFR-02 | Reproducible training from versioned code/config/data | Partial | Data & preprocessing reproducible via DVC + `uv.lock`; training pending |
| NFR-03 | Clear HTTP status codes & safe error messages | Not Started | With FastAPI implementation |
| NFR-04 | Secrets via env vars / local files, never committed | Not Started | Need `.env.example` & `.gitignore` rule for `.env` |
| NFR-05 | Input schema validation in API | Not Started | Need generated feature schema JSON (63 features) |
| NFR-06 | Persistent Docker volumes for DB & artifacts | Not Started | Planned for Week 3 |
| NFR-07 | Timestamped structured logs without secrets | Not Started | Planned with FastAPI |
| NFR-08 | Document hardware, software, dataset, limitations | Partial | Dataset & metrics documented here; README.md still empty |
| NFR-09 | Container health/readiness checks | Not Started | Planned for Week 3 |
| NFR-10 | Advisory only — no automatic traffic blocking | Compliant | By design |

---

## 7. Progress vs. Four-Week Delivery Plan

| Week | Goal | Current Status | Completed | Remaining |
|---|---|---|---|---|
| **Week 1** | Dataset, problem definition & baseline | **~75% Done** | Dataset acquired, EDA/inspection report, cleaning, binary label, 70/15/15 split, `uv` project structure, DVC setup | Baseline model metrics, FastAPI skeleton + `/health`, Docker Compose skeleton, DB/API contract draft, feature schema JSON |
| **Week 2** | Reproducible training & experiment tracking | **~20% Done** | DVC pipeline (`inspect_data` + `preprocess`) and `dvc push` | 3+ candidate algorithms (LogReg, Decision Tree, Random Forest, optional XGBoost), MLflow tracking, evaluation & comparison report, FastAPI `/predict`, PostgreSQL tables, unit/API tests |
| **Week 3** | Containerization, CI/CD & monitoring | **0% Done** | — | `configs/thresholds.yaml`, model registration & card, Dockerfiles + Compose, GitHub Actions CI/build workflows, Streamlit dashboard, Evidently drift report |
| **Week 4** | Stabilization, final testing & presentation | **0% Done** | — | End-to-end acceptance tests, rollback test, `README.md`, architecture diagrams, final report & demo |

---

## 8. SRS Project Acceptance Checklist Snapshot

### Data and ML
- [x] Dataset source and version documented (CIC-IDS2017, 8 CSVs tracked with MD5 in `data/raw.dvc`).
- [x] Data validation/profiling runs successfully (`inspect_data` stage).
- [x] Label mapping documented (`BENIGN` → `0`, all 14 attacks → `1`).
- [~] Leakage-aware split documented (stratified random split with dedup done; day-aware holdout/limitation documentation still needed).
- [ ] At least three algorithms compared.
- [ ] Metrics include recall, precision, F1, Macro F1, ROC-AUC, PR-AUC, FPR, and confusion matrix.
- [x] Final test set separated from training/validation (`data/processed/test.csv`).
- [ ] Model artifact includes preprocessing (`sklearn` `Pipeline`/`ColumnTransformer`).
- [ ] Model card and limitations documented.

### MLOps
- [x] DVC tracks dataset and pipeline (`dvc.yaml`, `dvc.lock`).
- [~] DVC remote configured (`localstorage` works locally; shared team remote still needed).
- [x] `dvc repro` works cleanly end-to-end.
- [ ] MLflow records parameters, metrics, and artifacts.
- [ ] Model version is registered and identifiable.
- [ ] Model approval criteria documented (`configs/thresholds.yaml`).

### Application & DevOps
- [ ] FastAPI health and prediction endpoints working.
- [ ] PostgreSQL prediction history persisted.
- [ ] Streamlit dashboard running.
- [ ] Evidently drift report generated.
- [ ] Dockerfiles & Docker Compose working with persistent volumes.
- [ ] GitHub Actions CI and Docker build workflows passing.
- [ ] Secrets excluded and `.env.example` committed.

### Submission
- [ ] `README.md` completed with setup guide.
- [ ] Architecture diagram included.
- [~] Progress report created (`PROJECT_PROGRESS.md`); weekly reports still needed.
- [ ] Final report and rehearsed 10–15 minute demo.

---

## 9. Key Risks & Mitigations

| Risk | Current Status / Observation | Mitigation |
|---|---|---|
| **Data leakage via random split** | Current split is stratified random across all 8 files; CIC-IDS2017 has day/capture-session effects. | Fit all scalers/imputers/resamplers on `train.csv` only; run an additional day-aware evaluation or document limitations clearly in the model card. |
| **Severe class imbalance** | `BENIGN` is 82.96% after dedup; rare classes (`Heartbleed`: 11, `Sql Injection`: 21, `Infiltration`: 36) have very few samples. | Use `class_weight="balanced"` or train-only resampling; select models using **PR-AUC, attack recall, F1, Macro F1, and FPR** rather than accuracy. |
| **Local-only DVC remote** | `.dvc/config` points to `C:/Users/p1/Desktop/NetGuard_dvc_storage`, which teammates and CI cannot access. | Configure a shared remote (e.g., S3/Dagshub/GDrive) before Week 2 collaboration. |
| **Large dataset size (~1.8 GB combined)** | Raw (884.6 MB) + processed (934.4 MB) slows local iterations and CI. | Use a small synthetic fixture for pytest/CI; optionally use a stratified dev subset when iterating on models locally. |
| **Duplicate `script/data/processed` drift** | Running `script/preprocess.ipynb` from `script/` wrote a duplicate copy outside `data/processed/`. | Use `script/preprocess.py` (via `dvc repro`) as the single source of truth; update `OUT_DIR` in the notebook if re-run interactively. |

---

## 10. Immediate Next Steps (Recommended Priority Order)

1. **Member A (Data, ML & DVC Lead):**
   - Export the canonical 63-feature schema to `configs/feature_schema.json` (excluding `Label` and `is_attack`) and share it with Member B as the API contract.
   - Add `mlflow` and optional `xgboost` dependencies via `uv add`.
   - Implement `script/train.py` and `script/evaluate.py` with a reusable `scikit-learn` `Pipeline` (scaling for Logistic Regression, `class_weight="balanced"`), comparing **Logistic Regression**, **Decision Tree**, and **Random Forest** (plus optional **XGBoost**).
   - Add `train` and `evaluate` stages to `dvc.yaml`, log runs to MLflow (`netguard_binary_intrusion_detection`), and record acceptance thresholds in `configs/thresholds.yaml`.
   - Plan a team-shared DVC remote to replace the local-only `localstorage` path.

2. **Member B (Backend, DevOps & Monitoring Lead):**
   - Scaffold FastAPI (`src/netguard/api.py`) with `GET /health`, `GET /model/info`, `POST /predict`, and `POST /predict/batch`.
   - Add `pytest` + synthetic test fixture in `tests/` and `.github/workflows/ci.yml` (Ruff + pytest).
   - Draft PostgreSQL schema (`predictions`, `model_deployments`) and `docker-compose.yml` (`api`, `dashboard`, `mlflow`, `postgres`).
   - Add `.env.example` and ignore `.env` in `.gitignore`.

3. **Shared:**
   - Merge `dvc-setup` into `main` once reviewed.
   - Populate `README.md` with clone, `uv sync`, `dvc pull`, and `dvc repro` instructions.
   - Update `script/preprocess.ipynb` to resolve `OUT_DIR` to the repo root's `data/processed/` if run interactively again.
