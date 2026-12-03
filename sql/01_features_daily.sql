CREATE OR REPLACE TABLE `anomaly_dataset.features_daily`  

AS 

 

WITH base AS ( 

  SELECT 

    user_id,  

    date,  

    entity_type,  

    event_type,  

    action, 

    resource_type, 

    country, 

    ip, 

    device_id, 

    bytes, 

    timestamp, 

    is_anomaly, 

    anomaly_type_ref, 

    case_id 

  FROM `anomaly_dataset.events_raw` 

  WHERE 

    user_id IS NOT NULL 

    AND date IS NOT NULL 

) 

 

SELECT 

  user_id, 

  date, 

  ANY_VALUE(entity_type)        AS entity_type, 

 

  COUNT(*)                      AS total_events, 

  COUNT(DISTINCT event_type)    AS num_event_types, 

  COUNT(DISTINCT action)        AS num_actions, 

  COUNT(DISTINCT resource_type) AS num_resource_types, 

  COUNT(DISTINCT country)       AS num_countries, 

  COUNT(DISTINCT ip)            AS num_ips, 

  COUNT(DISTINCT device_id)     AS num_devices, 

 

  SUM(bytes)                    AS bytes_total, 

  AVG(bytes)                    AS bytes_avg, 

  MAX(bytes)                    AS bytes_max, 

 

  MIN(timestamp)                AS first_event_ts, 

  MAX(timestamp)                AS last_event_ts, 

  TIMESTAMP_DIFF(MAX(timestamp), MIN(timestamp), MINUTE)  AS active_minutes, 

 

  SUM(CASE WHEN is_anomaly THEN 1 ELSE 0 END)             AS anomaly_events, 

  SAFE_DIVIDE( 

    SUM(CASE WHEN is_anomaly THEN 1 ELSE 0 END), 

    COUNT(*) 

  )                                                       AS anomaly_rate, 

  ARRAY_AGG(DISTINCT anomaly_type_ref IGNORE NULLS)       AS anomaly_types, 

  COUNT(DISTINCT case_id)                                 AS num_cases, 

 

  COUNTIF(event_type = "admin")                           AS num_admin_events, 

  COUNTIF(action = "grant_role")                          AS num_grant_role, 

  COUNTIF(action = "login_failed")                        AS num_failed_logins, 

  COUNTIF(action = "download")                            AS num_downloads, 

  COUNTIF(EXTRACT(HOUR FROM timestamp) < 6)               AS off_hours_events 

 

FROM base 

GROUP BY 

  user_id, 

  Date;
