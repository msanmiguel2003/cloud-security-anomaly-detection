# Cloud Security Anomaly Detection

**Hybrid user-behaviour anomaly detection in Google Cloud, combining deterministic security rules, statistical Z-scores and Isolation Forest.**

Bachelor's Thesis (*Trabajo Fin de Grado*) — BSc in Cybersecurity Engineering, Universidad Rey Juan Carlos (URJC), 2025–2026.

> **Scope:** Academic proof of concept using **synthetic events**, not a production security monitoring platform.

## Overview

This project studies suspicious activity in a simulated cloud environment. Event logs are transformed into daily per-user behavioural features, compared with statistical baselines, evaluated using security rules and an unsupervised machine-learning model, and combined into an explainable risk score. Results were explored through interactive Power BI dashboards connected to BigQuery.

### Architecture

![Project architecture](docs/images/architecture.png)

### Processing pipeline

![BigQuery processing pipeline](docs/images/pipeline.png)

The main processing stages are:

1. **Generate synthetic events** with known anomalous scenarios.
2. **Load `events_raw` into BigQuery** (manual import).
3. **Aggregate daily user features** (`features_daily`).
4. **Build per-user baselines** (`baseline_user`) and **calculate Z-scores** (`zscores_daily`).
5. **Detect rule-based anomalies** (`detections_daily`) and **run Isolation Forest** (`ml_scores_daily`).
6. **Combine detection signals** into `risk_aggregated` and analyse in Power BI.

## Detection methods

- **Security rules:** threshold-based detection for indicators such as failed logins, privilege changes, unusual geolocation or devices, off-hours activity and abnormal transfers.
- **Statistical detection:** per-user Z-scores indicate deviations from typical activity.
- **Machine learning:** Isolation Forest (100 trees, contamination set to 0.05) using scaled behavioural features.
- **Risk aggregation:** normalized rule score (40%) and ML score (60%) combine into LOW, MEDIUM or HIGH classifications. The weights were chosen for this experiment.

## Dataset and reported results

The provided CSV contains **15,902 simulated events**, including **14,386 human-user events**, generated over 14 days. The system models 20 human users alongside 6 service accounts. The thesis evaluates 280 human user-day observations.

| Metric | Reported result |
|---|---:|
| Human users evaluated | 20 |
| Days | 14 |
| User-day observations | 280 |
| Final HIGH risk | 11 |
| Final MEDIUM risk | 19 |
| Final LOW risk | 250 |
| Agreement between rule and ML risk categories | 82.5% |

The 82.5% figure measures **agreement of risk classifications** between the two approaches in the thesis experiment; **it is not an accuracy or detection-rate claim**.

## Power BI dashboards

**Overview** — risk distribution, affected users, trends and behavioural heatmap.

![Overview dashboard](docs/images/powerbi-overview.png)

**User Analysis** — alert evidence, anomalous behaviour and underlying events.

![User Analysis dashboard](docs/images/powerbi-user-analysis.png)

**ML vs Rules** — class distribution and agreement between detection methods.

![ML vs Rules dashboard](docs/images/powerbi-ml-vs-rules.png)

*Dashboard screenshots extracted from the thesis. The interactive `.pbix` file is not included.*

## Repository structure

```text
cloud-security-anomaly-detection/
├── README.md
├── requirements.txt
├── .env.example
├── src/
│   ├── generador_eventos.py
│   └── ML_IsolationForest_deteccion.py
├── sql/
│   ├── 01_features_daily.sql
│   ├── 02_baseline_user.sql
│   ├── 03_zscores_daily.sql
│   ├── 04_detections_daily.sql
│   ├── 05_risk_aggregated.sql
│   ├── 06_compare_risk_distributions.sql
│   └── 07_compare_rules_vs_ml.sql
├── data/
│   └── eventos_generados.csv
└── docs/images/
```

## Running the project

**Requirements:** Python 3, Google Cloud project with BigQuery access, and Google Cloud Application Default Credentials. Running BigQuery jobs may incur costs.

1. Install dependencies from the repository root:

   ```bash
   python -m venv .venv
   # Activate the environment for your operating system
   pip install -r requirements.txt
   ```

2. Generate or reuse the synthetic CSV:

   ```bash
   python src/generador_eventos.py
   ```

3. In Google Cloud, create a BigQuery dataset named `anomaly_dataset` in the **EU** location. Import `data/eventos_generados.csv` as the table `events_raw`, using the field types described below. Configure CSV headers and boolean/timestamp types appropriately.

   | Fields | BigQuery type |
   |---|---|
   | `Id`, `user_id`, `entity_type`, `event_type`, `action`, `resource_type`, `country`, `ip`, `device_id`, `anomaly_type_ref`, `case_id` | STRING |
   | `timestamp` | TIMESTAMP |
   | `date` | DATE |
   | `bytes` | INT64 |
   | `is_anomaly` | BOOL |

4. Run SQL scripts `01` through `04` **in order** in the BigQuery editor. These scripts create the intermediate and rules-detection tables.

5. Authenticate with Google Cloud using Application Default Credentials, set your project ID, then run the ML component:

   ```bash
   # Linux/macOS/Cloud Shell
   export GCP_PROJECT_ID=your-google-cloud-project-id
   python src/ML_IsolationForest_deteccion.py
   ```

   In Windows PowerShell, set `$env:GCP_PROJECT_ID = "your-google-cloud-project-id"` before running the Python command. The script creates/replaces `ml_scores_daily`.

6. Run `sql/05_risk_aggregated.sql` to combine the scores. The optional scripts `06` and `07` compare the detection approaches.

**Note:** This repository preserves the original research queries and detection logic. The workflow is documented but has **not been verified end-to-end in a fresh GCP project**. The SQL assumes the `anomaly_dataset` dataset and uses unqualified BigQuery table identifiers as in the original work.

## Limitations and future work

- Evaluated with synthetic, intentionally injected anomaly scenarios rather than production event logs.
- The statistical baseline was computed over the experimental period; a production design should use historical training windows to avoid data leakage.
- Detection rules and risk thresholds are experiment-specific.
- Potential next steps include streaming ingestion, periodic model retraining, additional cloud platforms and SOC/SOAR integrations.

## Author

**Miguel San Miguel Torres**  
BSc in Cybersecurity Engineering — Universidad Rey Juan Carlos (URJC)

*This is an academic project. No corporate or production cloud logs are included.*
