CREATE OR REPLACE TABLE `anomaly_dataset.baseline_user` AS
SELECT
  user_id,
  COUNT(*) AS days_observed,

  -- Volumen de actividad
  AVG(total_events) AS mu_total_events,
  STDDEV_POP(total_events) AS sd_total_events,

  -- Diversidad / uso
  AVG(num_actions) AS mu_num_actions,
  STDDEV_POP(num_actions) AS sd_num_actions,

  AVG(num_resource_types) AS mu_num_resource_types,
  STDDEV_POP(num_resource_types) AS sd_num_resource_types,

  -- Contexto
  AVG(num_countries) AS mu_num_countries,
  STDDEV_POP(num_countries) AS sd_num_countries,

  AVG(num_devices) AS mu_num_devices,
  STDDEV_POP(num_devices) AS sd_num_devices,

  -- Datos
  AVG(bytes_total) AS mu_bytes_total,
  STDDEV_POP(bytes_total) AS sd_bytes_total,

  AVG(num_downloads) AS mu_num_downloads,
  STDDEV_POP(num_downloads) AS sd_num_downloads,

  -- Seguridad
  AVG(num_failed_logins) AS mu_failed_logins,
  STDDEV_POP(num_failed_logins) AS sd_failed_logins,

  AVG(num_admin_events) AS mu_admin_events,
  STDDEV_POP(num_admin_events) AS sd_admin_events,

  AVG(num_grant_role) AS mu_grant_role,
  STDDEV_POP(num_grant_role) AS sd_grant_role,

  -- Temporal
  AVG(off_hours_events) AS mu_off_hours,
  STDDEV_POP(off_hours_events) AS sd_off_hours,

  AVG(active_minutes) AS mu_active_minutes,
  STDDEV_POP(active_minutes) AS sd_active_minutes

FROM `anomaly_dataset.features_daily`
WHERE entity_type = "human"
GROUP BY user_id;
