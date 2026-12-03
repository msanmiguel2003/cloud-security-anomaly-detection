CREATE OR REPLACE TABLE `anomaly_dataset.risk_aggregated` AS

WITH joined AS (
  SELECT
    d.user_id,
    d.date,
    d.entity_type,

    -- Reglas
    d.score_rules,
    d.bonus_rules,
    d.risk_level AS rule_risk_level,

    -- ML
    m.ml_score,
    m.ml_is_anomaly,
    m.ml_risk_level,

    -- Flags de reglas
    d.flag_activity_spike_user_day,
    d.flag_burst_data_transfer,
    d.flag_login_from_far_country,
    d.flag_impossible_travel,
    d.flag_new_country_or_device,
    d.flag_off_hours_activity,
    d.flag_failed_login_burst,
    d.flag_privilege_escalation_sequence,

    -- Evidencias
    d.evidences,

    -- Campos útiles
    d.total_events,
    d.bytes_total,
    d.num_downloads,
    d.num_failed_logins,
    d.num_admin_events,
    d.num_grant_role,
    d.num_countries,
    d.num_devices,
    d.off_hours_events,
    d.active_minutes,

    -- Evaluación sintética
    d.anomaly_events,
    d.anomaly_rate,
    d.anomaly_types,
    d.num_cases
  FROM `anomaly_dataset.detections_daily` d
  JOIN `anomaly_dataset.ml_scores_daily` m
    ON d.user_id = m.user_id
   AND d.date = m.date
),

normalized AS (
  SELECT
    *,
    SAFE_DIVIDE(
      score_rules - MIN(score_rules) OVER(),
      NULLIF(MAX(score_rules) OVER() - MIN(score_rules) OVER(), 0)
    ) AS score_rules_norm
  FROM joined
)

SELECT
  user_id,
  date,
  entity_type,

  -- Scores originales
  score_rules,
  bonus_rules,
  ml_score,

  -- Score de reglas normalizado
  ROUND(score_rules_norm, 6) AS score_rules_norm,

  -- Score final agregado
  ROUND(
    0.4 * score_rules_norm + 0.6 * ml_score,
    6
  ) AS final_score,

  -- Nivel de riesgo final
  CASE
    WHEN (0.4 * score_rules_norm + 0.6 * ml_score) >= 0.70 THEN 'HIGH'
    WHEN (0.4 * score_rules_norm + 0.6 * ml_score) >= 0.45 THEN 'MEDIUM'
    ELSE 'LOW'
  END AS final_risk_level,

  -- Niveles individuales
  rule_risk_level,
  ml_risk_level,

  -- Fuente de detección
  CASE
    WHEN score_rules > 0 AND ml_is_anomaly = 1 THEN 'RULES + ML'
    WHEN score_rules > 0 AND ml_is_anomaly = 0 THEN 'RULES_ONLY'
    WHEN score_rules = 0 AND ml_is_anomaly = 1 THEN 'ML_ONLY'
    ELSE 'NORMAL'
  END AS detection_source,

  -- Flags de reglas
  flag_activity_spike_user_day,
  flag_burst_data_transfer,
  flag_login_from_far_country,
  flag_impossible_travel,
  flag_new_country_or_device,
  flag_off_hours_activity,
  flag_failed_login_burst,
  flag_privilege_escalation_sequence,

  -- Evidencias
  evidences,

  -- Campos útiles
  total_events,
  bytes_total,
  num_downloads,
  num_failed_logins,
  num_admin_events,
  num_grant_role,
  num_countries,
  num_devices,
  off_hours_events,
  active_minutes,

  -- Evaluación sintética
  anomaly_events,
  anomaly_rate,
  anomaly_types,
  num_cases

FROM normalized;














SELECT
  final_risk_level AS risk_level,
  COUNT(*) AS days,
  SUM(
    CASE 
      WHEN anomaly_events > 0 OR ARRAY_LENGTH(anomaly_types) > 0 THEN 1 
      ELSE 0 
    END
  ) AS days_with_anomaly,
  ROUND(
    100 * SUM(
      CASE 
        WHEN anomaly_events > 0 OR ARRAY_LENGTH(anomaly_types) > 0 THEN 1 
        ELSE 0 
      END
    ) / COUNT(*),
    2
  ) AS pct_days_with_anomaly
FROM `anomaly_dataset.risk_aggregated`
GROUP BY final_risk_level
ORDER BY final_risk_level;











SELECT
  detection_source,
  final_risk_level,
  COUNT(*) AS total
FROM `anomaly_dataset.risk_aggregated`
GROUP BY detection_source, final_risk_level
ORDER BY detection_source, final_risk_level;
