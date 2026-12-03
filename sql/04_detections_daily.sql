CREATE OR REPLACE TABLE `anomaly_dataset.detections_daily` AS

-- ────────────────────────────────────────────────
-- 1. Normalizar NULLs en z-scores
-- ────────────────────────────────────────────────
WITH z AS (
  SELECT
    * EXCEPT(
      z_total_events, z_bytes_total, z_num_downloads, z_failed_logins,
      z_admin_events, z_grant_role, z_num_countries, z_num_devices,
      z_num_actions, z_num_resource_types, z_off_hours, z_active_minutes
    ),
    IFNULL(z_total_events,       0) AS z_total_events,
    IFNULL(z_bytes_total,        0) AS z_bytes_total,
    IFNULL(z_num_downloads,      0) AS z_num_downloads,
    IFNULL(z_failed_logins,      0) AS z_failed_logins,
    IFNULL(z_admin_events,       0) AS z_admin_events,
    IFNULL(z_grant_role,         0) AS z_grant_role,
    IFNULL(z_num_countries,      0) AS z_num_countries,
    IFNULL(z_num_devices,        0) AS z_num_devices,
    IFNULL(z_num_actions,        0) AS z_num_actions,
    IFNULL(z_num_resource_types, 0) AS z_num_resource_types,
    IFNULL(z_off_hours,          0) AS z_off_hours,
    IFNULL(z_active_minutes,     0) AS z_active_minutes
  FROM `anomaly_dataset.zscores_daily`
  WHERE entity_type = 'human'
),

-- ────────────────────────────────────────────────
-- 2. Scores parciales + reglas deterministas
-- ────────────────────────────────────────────────
scored AS (
  SELECT
    *,

    -- Scores individuales (mantenemos los tuyos)
    IF(z_total_events  >= 2.5, 2, 0)                                           AS s_activity_spike,
    IF(z_bytes_total   >= 3,   3, 0) + IF(z_num_downloads >= 3, 2, 0)          AS s_burst_transfer,
    IF(z_num_countries >= 2,   2, 0)                                           AS s_far_country,
    IF(z_num_countries >= 2 AND z_num_devices >= 2, 4, 0)                      AS s_impossible_travel,
    IF(z_num_countries >= 2,   2, 0) + IF(z_num_devices >= 2, 2, 0)            AS s_new_country_device,
    IF(z_off_hours     >= 1.5, 2, 0) + IF(z_active_minutes >= 3, 1, 0)         AS s_off_hours,

    -- ✅ FAILED LOGIN BURST (mejora)
    -- Regla determinista: num_failed_logins >= 5
    -- Regla estadística más sensible: z_failed_logins >= 2
    IF(num_failed_logins >= 5, 4, 0)
      + IF(z_failed_logins >= 2, 2, 0)                                         AS s_failed_logins,

    -- ✅ PRIVILEGE ESCALATION (mejora)
    -- Regla determinista crítica: num_grant_role > 0
    -- Mantengo tus señales estadísticas como complemento
    IF(num_grant_role > 0, 6, 0)
      + IF(z_admin_events  >= 3, 3, 0)
      + IF(z_grant_role    >= 3, 4, 0)
      + IF(z_num_actions >= 3 AND z_num_resource_types >= 3, 2, 0)             AS s_privilege_escalation,

    -- Flags calculadas aquí para bonus por combinación (sin duplicar lógica)
    IF(z_total_events  >= 2.5,                                 1, 0) AS f_activity_spike_user_day,
    IF(z_bytes_total   >= 3   OR z_num_downloads >= 3,         1, 0) AS f_burst_data_transfer,
    IF(z_num_countries >= 2,                                   1, 0) AS f_login_from_far_country,
    IF(z_num_countries >= 2   AND z_num_devices >= 2,          1, 0) AS f_impossible_travel,
    IF(z_num_countries >= 2   OR  z_num_devices >= 2,          1, 0) AS f_new_country_or_device,
    IF(z_off_hours     >= 1.5 OR  z_active_minutes >= 3,       1, 0) AS f_off_hours_activity,

    -- Failed-login flag (mejorado)
    IF(num_failed_logins >= 5 OR z_failed_logins >= 2,         1, 0) AS f_failed_login_burst,

    -- Privilege flag (mejorado)
    IF(num_grant_role > 0
       OR z_grant_role >= 3
       OR z_admin_events >= 3
       OR (z_num_actions >= 3 AND z_num_resource_types >= 3),  1, 0) AS f_privilege_escalation_sequence

  FROM z
),

-- ────────────────────────────────────────────────
-- 3. Risk score total (suma + bonus por combinación)
-- ────────────────────────────────────────────────
risk AS (
  SELECT
    *,

    -- Número de flags activas (para bonus)
    (
      f_activity_spike_user_day +
      f_burst_data_transfer +
      f_login_from_far_country +
      f_impossible_travel +
      f_new_country_or_device +
      f_off_hours_activity +
      f_failed_login_burst +
      f_privilege_escalation_sequence
    ) AS num_flags,

    -- Risk score base
    (
      s_activity_spike
      + s_burst_transfer
      + s_far_country
      + s_impossible_travel
      + s_new_country_device
      + s_off_hours
      + s_failed_logins
      + s_privilege_escalation
    ) AS risk_score_base

  FROM scored
)

-- ────────────────────────────────────────────────
-- 4. Proyección final
-- ────────────────────────────────────────────────
SELECT
  -- Identidad
  user_id,
  date,
  entity_type,

  -- Features clave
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

  -- Z-scores
  z_total_events,
  z_bytes_total,
  z_num_downloads,
  z_failed_logins,
  z_admin_events,
  z_grant_role,
  z_num_countries,
  z_num_devices,
  z_num_actions,
  z_num_resource_types,
  z_off_hours,
  z_active_minutes,

  -- Flags (usamos las calculadas en scored)
  f_activity_spike_user_day            AS flag_activity_spike_user_day,
  f_burst_data_transfer                AS flag_burst_data_transfer,
  f_login_from_far_country             AS flag_login_from_far_country,
  f_impossible_travel                  AS flag_impossible_travel,
  f_new_country_or_device              AS flag_new_country_or_device,
  f_off_hours_activity                 AS flag_off_hours_activity,
  f_failed_login_burst                 AS flag_failed_login_burst,
  f_privilege_escalation_sequence      AS flag_privilege_escalation_sequence,

  -- Scores parciales
  s_activity_spike        AS score_activity_spike_user_day,
  s_burst_transfer        AS score_burst_data_transfer,
  s_far_country           AS score_login_from_far_country,
  s_impossible_travel     AS score_impossible_travel,
  s_new_country_device    AS score_new_country_or_device,
  s_off_hours             AS score_off_hours_activity,
  s_failed_logins         AS score_failed_login_burst,
  s_privilege_escalation  AS score_privilege_escalation_sequence,

  -- Bonus por combinación de señales
IF(num_flags >= 3, 2, 0) AS bonus_rules,

-- Score basado en reglas (incluye bonus)
risk_score_base + IF(num_flags >= 3, 2, 0) AS score_rules,

-- Nivel de riesgo basado en reglas
CASE
  WHEN (risk_score_base + IF(num_flags >= 3, 2, 0)) >= 7 THEN 'HIGH'
  WHEN (risk_score_base + IF(num_flags >= 3, 2, 0)) >= 3 THEN 'MEDIUM'
  ELSE                                       'LOW'
END AS risk_level,

  -- Evidencias (actualizadas con nuevas reglas)
  ARRAY(
    SELECT e FROM UNNEST([
      IF(z_total_events  >= 2.5,
         CONCAT('activity_spike_user_day: z_total_events=', ROUND(z_total_events, 2)),  NULL),

      IF(z_bytes_total   >= 3,
         CONCAT('burst_activity: z_bytes_total=', ROUND(z_bytes_total, 2)), NULL),
      IF(z_num_downloads >= 3,
         CONCAT('burst_small_downloads: z_num_downloads=', ROUND(z_num_downloads, 2)), NULL),

      IF(z_num_countries >= 2,
         CONCAT('login_from_far_country: z_num_countries=', ROUND(z_num_countries, 2)), NULL),

      IF(z_num_countries >= 2 AND z_num_devices >= 2,
         CONCAT('impossible_travel: z_num_countries=', ROUND(z_num_countries, 2),
                ', z_num_devices=', ROUND(z_num_devices, 2)), NULL),

      IF(z_num_countries >= 2 OR z_num_devices >= 2,
         CONCAT('new_country_or_device: z_num_countries=', ROUND(z_num_countries, 2),
                ', z_num_devices=', ROUND(z_num_devices, 2)), NULL),

      IF(z_off_hours >= 1.5 OR z_active_minutes >= 3,
         CONCAT('off_hours_activity: z_off_hours=', ROUND(z_off_hours, 2),
                ', z_active_minutes=', ROUND(z_active_minutes, 2)), NULL),

      -- ✅ Failed login (determinista + estadística)
      IF(num_failed_logins >= 5 OR z_failed_logins >= 2,
         CONCAT('failed_login_burst: num_failed_logins=', num_failed_logins,
                ', z_failed_logins=', ROUND(z_failed_logins, 2)), NULL),

      -- ✅ Privilege escalation (determinista crítica)
      IF(num_grant_role > 0
         OR z_grant_role >= 3
         OR z_admin_events >= 3
         OR (z_num_actions >= 3 AND z_num_resource_types >= 3),
         CONCAT('privilege_escalation_sequence: num_grant_role=', num_grant_role,
                ', z_admin_events=', ROUND(z_admin_events, 2),
                ', z_grant_role=', ROUND(z_grant_role, 2)), NULL),

      -- Bonus por combinación
      IF(num_flags >= 3,
         CONCAT('multi-signal: num_flags=', num_flags, ' (+2 risk bonus)'), NULL)
    ]) e
    WHERE e IS NOT NULL
  ) AS evidences,

  -- Evaluación (sintético)
  anomaly_events,
  anomaly_rate,
  anomaly_types,
  num_cases

FROM risk;













SELECT
  risk_level,
  COUNT(*) AS days,
  SUM(CASE WHEN anomaly_events > 0 OR ARRAY_LENGTH(anomaly_types) > 0 THEN 1 ELSE 0 END) AS days_with_anomaly
FROM `anomaly_dataset.detections_daily`
GROUP BY risk_level
ORDER BY risk_level;





SELECT
  anom AS anomaly_type,
  risk_level,
  COUNT(*) AS days
FROM `anomaly_dataset.detections_daily`,
UNNEST(anomaly_types) AS anom
GROUP BY anomaly_type, risk_level
ORDER BY anomaly_type, risk_level;
