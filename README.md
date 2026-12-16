# LogPulse — AI-Powered Predictive Incident Intelligence

LogPulse analyses application and infrastructure logs, extracts structured event templates and numerical time-series metrics, detects anomalies using causal statistical and unsupervised ML models, validates detections against ground-truth labels, and surfaces interactive explanations via a FastAPI + React dashboard.

---

## 1. End-to-End Architecture & Data Flow

```mermaid
flowchart TD
    subgraph IN["Raw Log Datasets (data/)"]
        OS["OpenStack Logs (normal1, abnormal, 2k)"]
        AP["Apache Logs (Apache_2k.log)"]
        SSH["OpenSSH Logs (OpenSSH_2k.log)"]
    end

    subgraph M1["Milestone 1: Ingestion, Parsing & Windowing"]
        EXP["m1_explore.py: File Discovery & Profiling"]
        PARSE["m1_parse.py: Multi-Format Parser + Drain3 Templates"]
        M1MET["m1_metrics.py: Event Flags & 1-Min Windows"]
        M1OUT["outputs/structured_logs.parquet (76,745 rows)"]
        EXP --> PARSE --> M1MET --> M1OUT
    end

    OS --> EXP
    AP --> EXP
    SSH --> EXP

    subgraph M2["Milestone 2: Independent Anomaly Detection & Validation"]
        DEDUP["m2_data_loader.py: Exclude OpenStack_2k Prefix (74,745 rows)"]
        NUM["m2_metrics_detector.py: Causal Rolling Z-Score + Isolation Forest"]
        APD["m2_apache_detector.py: Drain3 Freq + MAD Z-Score + JS Div + IF"]
        SSHD["m2_openssh_detector.py: Auth Burst + MAD Z-Score + JS Div + IF"]
        OSD["m2_openstack_detector.py: 60/40 Chronological Split + VM Build Stalls + Label Validation"]
        PIPE["m2_pipeline.py & m2_schema.py: Merge, Severity Rules, Evaluation"]
        DEDUP --> NUM
        DEDUP --> APD
        DEDUP --> SSHD
        DEDUP --> OSD
        NUM --> PIPE
        APD --> PIPE
        SSHD --> PIPE
        OSD --> PIPE
    end

    M1OUT --> DEDUP

    subgraph STORE["Persisted Cache (outputs/)"]
        DB["logpulse.db (SQLite: anomalies, metadata, ai_insights_cache)"]
        FILES["detected_anomalies.parquet, day1_insights.json, day2_incidents.json, m2_evaluation.json"]
    end

    PIPE --> DB
    PIPE --> FILES

    subgraph AGENTS["LangGraph Multi-Agent Layer (src/m2_agent.py)"]
        INV["Day 1: Log Investigator Agent (investigator_node)"]
        CRIT["Day 1: Critic / False-Positive Filter (critic_node)"]
        CORR["Day 2: Cross-Service Correlator (correlator_node)"]
        PRED["Day 2: Failure Predictor (predictor_node)"]
        PREV["Day 2: Preventive Action Agent (prevention_node)"]
        INV --> CRIT --> CORR --> PRED --> PREV
    end

    FILES --> INV
    PREV --> DB
    PREV --> FILES

    subgraph APP["Backend API, AI Insights & Web Dashboard"]
        API["src/api.py: FastAPI REST Server"]
        LLM["Groq openai/gpt-oss-120b (with Deterministic Fallback)"]
        UI["React + Vite + Recharts Dashboard (6 Tabs including Agentic Pipeline)"]
        API <--> LLM
        API --> UI
    end

    DB --> API
    FILES --> API
```

---

## 2. Repository Structure

```text
├── data/                         # Input log datasets
│   ├── Apache_2k.log             # web_app (2,000 lines)
│   ├── OpenSSH_2k.log            # auth_security (2,000 lines)
│   ├── OpenStack_2k.log          # exact prefix of openstack_normal1.log (excluded in M2 dedup)
│   ├── openstack_normal1.log     # infra_cloud normal baseline (52,312 lines)
│   └── openstack_abnormal.log    # infra_cloud abnormal run (18,434 lines)
├── src/
│   ├── common.py               # Milestone 1: shared paths, regexes & source classification
│   ├── m1_explore.py             # Milestone 1: file discovery & profiling
│   ├── m1_parse.py               # Milestone 1: multi-format parser, Drain3 mining, timeline alignment
│   ├── m1_metrics.py             # Milestone 1: event flags & 1-min windowed metrics
│   ├── m1_visualize.py           # Milestone 1: static matplotlib/seaborn charts
│   ├── m2_schema.py              # Milestone 2: AnomalyRecord schema, severity rules, deterministic insights
│   ├── m2_data_loader.py         # Milestone 2: deduplicated M1 loader & clean raw-timestamp windowing
│   ├── m2_metrics_detector.py    # Milestone 2: causal rolling Z-score + Isolation Forest on numerical series
│   ├── m2_apache_detector.py     # Milestone 2: Apache Drain3 template-frequency, MAD & JS-divergence detector
│   ├── m2_openssh_detector.py    # Milestone 2: OpenSSH auth-failure burst & break-in detector
│   ├── m2_openstack_detector.py  # Milestone 2: OpenStack VM lifecycle/duration + chronological validation
│   ├── m2_ai_insights.py         # Milestone 2: Groq LLM insight generator with deterministic fallback
│   ├── m2_agent.py               # Day 1 & Day 2 LangGraph 5-agent workflow (Investigator, Critic, Correlator, Predictor, Prevention)
│   ├── m2_correlator.py          # Day 2: evidence-based correlation, root-cause ranking & graph builder
│   ├── m2_predictor.py           # Day 2: trajectory classification, factor breakdown & OpenStack risk validation
│   ├── m2_prevention.py          # Day 2: domain-specific preventive recommendations & Groq fallback
│   ├── m2_pipeline.py            # Milestone 2: orchestrator & SQLite/JSON/Parquet persistence
│   └── api.py                    # FastAPI backend & built SPA server
├── frontend/                     # React + Vite + Recharts dashboard
├── tests/test_milestone2.py      # Automated pipeline, validation, and API tests
├── run_milestone1.py             # Milestone 1 runner (preserved intact)
├── run_milestone2.py             # Milestone 2 detection & validation runner
└── requirements.txt              # Python dependencies
```

---

## 3. Dataset & Integrity Notes

- **Actual workspace datasets:** `data/` contains **OpenStack (`infra_cloud`)**, **Apache (`web_app`)**, and **OpenSSH (`auth_security`)** logs (there is no separate OS-Metrics CSV file in `data/`). Numerical time-series detection runs on real 1-minute metrics (`avg_latency_ms`, `p95_latency_ms`, `slow_request_count`, `log_volume`, `error_count`, `warn_count`, `auth_failure_count`, `http_5xx`, `error_rate`) and OpenStack `nova-compute` VM spawn/build durations extracted from the logs.
- **Independent environments:** Each dataset is analysed strictly independently on its own `raw_timestamp`. No cross-service causal links are inferred.
- **Deduplication:** `OpenStack_2k.log` (2,000 rows) is an exact prefix of `openstack_normal1.log`; Milestone 2 removes those 2,000 duplicate rows (`76,745 -> 74,745` parsed rows) to avoid double-counting or train/test leakage.

---

## 4. Detection & Validation Methodology

1. **Numerical Time Series (`src/m2_metrics_detector.py`)**
   - Uses **strictly causal** rolling statistics (`window=15`, `.shift(1)`) so future observations never leak into past baselines.
   - Combines **Causal Rolling Z-score** with **Isolation Forest** (`RobustScaler`, fit on chronological baseline split).
2. **Apache & OpenSSH Log Pipelines (`src/m2_apache_detector.py`, `src/m2_openssh_detector.py`)**
   - Reuses Milestone 1 **Drain3** log templates per 1-minute active window.
   - Detects error/auth-failure bursts and template distribution shifts using **MAD robust Z-score**, **Jensen-Shannon divergence**, and **Isolation Forest**.
   - Explicitly labelled as **unsupervised/heuristic detections** because `Apache_2k.log` and `OpenSSH_2k.log` have no external ground-truth anomaly label files.
3. **OpenStack Log & Lifecycle Validation (`src/m2_openstack_detector.py`)**
   - Splits `openstack_normal1.log` chronologically (**60% train / 40% holdout test**), then evaluates against unseen holdout normal data and `openstack_abnormal.log`.
   - Captures both per-VM build/spawn stalls (`27.61s–51.59s` in `abnormal` vs `<= 22.91s` across normal instances) and localized error bursts (`InvalidDiskInfo` traceback & HTTP `503` in `normal1`).
4. **Explainable Severity & AI Insights (`src/m2_schema.py`, `src/m2_ai_insights.py`)**
   - Assigns `Critical / High / Medium / Low` from deviation magnitude, persistence, critical pattern flags, and multi-detector consensus.
   - `anomaly_score` is an uncalibrated detector outlier score, never presented as a calibrated failure probability.
   - Target Groq LLM (`openai/gpt-oss-120b` with `reasoning_effort="low"`, overrideable via `LOGPULSE_GROQ_MODEL`) explains detected anomalies from structured evidence; falls back deterministically when offline or unconfigured. Set `GROQ_API_KEY` or place your `gsk_...` key in `groq keys.txt`.

---

## 5. Setup & Execution

### Prerequisites
- Python 3.11+ (`pip install -r requirements.txt`)
- Node.js 18+ (only needed if modifying `frontend/`)

### Run Milestone 1 (if `outputs/structured_logs.parquet` is not already built)
```bash
python run_milestone1.py
```

### Run Milestone 2 Detection & Validation Pipeline
```bash
python run_milestone2.py
```
Outputs are persisted to `outputs/logpulse.db` (SQLite), `outputs/m2_anomalies.json`, `outputs/m2_evaluation.json`, `outputs/m2_summary.json`, and `outputs/m2_enriched_timeseries.parquet`.

### Start Backend & Interactive Dashboard
```bash
uvicorn src.api:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000` in your browser (serves both the `/api/*` endpoints and the built React dashboard in `frontend/dist`).

For frontend development hot-reload:
```bash
cd frontend
npm install
npm run dev
```

### Run Automated Tests
```bash
pytest -v
```
