SELECT
  d.risk_level AS rule_level,
  m.ml_risk_level AS ml_level,
  COUNT(*) AS total
FROM `anomaly_dataset.detections_daily` d
JOIN `anomaly_dataset.ml_scores_daily` m
ON d.user_id = m.user_id AND d.date = m.date
GROUP BY rule_level, ml_level
ORDER BY total DESC;
