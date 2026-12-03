CREATE OR REPLACE TABLE `anomaly_dataset.zscores_daily` AS
SELECT
  fd.*,

  SAFE_DIVIDE(fd.total_events - b.mu_total_events, NULLIF(b.sd_total_events, 0))                   AS z_total_events,
  SAFE_DIVIDE(fd.bytes_total - b.mu_bytes_total, NULLIF(b.sd_bytes_total, 0))                      AS z_bytes_total,
  SAFE_DIVIDE(fd.num_downloads - b.mu_num_downloads, NULLIF(b.sd_num_downloads, 0))                AS z_num_downloads,

  SAFE_DIVIDE(fd.num_failed_logins - b.mu_failed_logins, NULLIF(b.sd_failed_logins, 0))            AS z_failed_logins,
  SAFE_DIVIDE(fd.num_admin_events - b.mu_admin_events, NULLIF(b.sd_admin_events, 0))               AS z_admin_events,
  SAFE_DIVIDE(fd.num_grant_role - b.mu_grant_role, NULLIF(b.sd_grant_role, 0))                     AS z_grant_role,

  SAFE_DIVIDE(fd.num_countries - b.mu_num_countries, NULLIF(b.sd_num_countries, 0))                AS z_num_countries,
  SAFE_DIVIDE(fd.num_devices - b.mu_num_devices, NULLIF(b.sd_num_devices, 0))                      AS z_num_devices,

  SAFE_DIVIDE(fd.num_actions - b.mu_num_actions, NULLIF(b.sd_num_actions, 0))                      AS z_num_actions,
  SAFE_DIVIDE(fd.num_resource_types - b.mu_num_resource_types, NULLIF(b.sd_num_resource_types, 0)) AS z_num_resource_types,

  SAFE_DIVIDE(fd.off_hours_events - b.mu_off_hours, NULLIF(b.sd_off_hours, 0))                     AS z_off_hours,
  SAFE_DIVIDE(fd.active_minutes - b.mu_active_minutes, NULLIF(b.sd_active_minutes, 0))             AS z_active_minutes

FROM `anomaly_dataset.features_daily` fd
JOIN `anomaly_dataset.baseline_user` b
ON fd.user_id = b.user_id
WHERE fd.entity_type = "human"
