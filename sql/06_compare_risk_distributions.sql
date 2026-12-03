WITH ml AS (
  SELECT
    ml_risk_level AS risk_level,
    COUNT(*) AS total_ml
  FROM `anomaly_dataset.ml_scores_daily`
  GROUP BY ml_risk_level
),

rules AS (
  SELECT
    risk_level,
    COUNT(*) AS total_rules
  FROM `anomaly_dataset.detections_daily`
  GROUP BY risk_level
)

SELECT
  COALESCE(ml.risk_level, rules.risk_level) AS risk_level,
  total_ml,
  total_rules
FROM ml
FULL OUTER JOIN rules
ON ml.risk_level = rules.risk_level
ORDER BY risk_level;
