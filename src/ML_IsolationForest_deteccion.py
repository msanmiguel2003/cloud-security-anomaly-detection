import os
import pandas as pd
import numpy as np
from google.cloud import bigquery
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

PROJECT_ID = os.environ.get("GCP_PROJECT_ID")
if not PROJECT_ID:
    raise ValueError("Set the GCP_PROJECT_ID environment variable before running this script.")
DATASET_ID = "anomaly_dataset"
TABLA_ORIGEN = "zscores_daily"
TABLA_DEST = "ml_scores_daily"

FEATURES = [
    "z_total_events", "z_bytes_total", "z_num_downloads", 
    "z_failed_logins", "z_admin_events", "z_grant_role", "z_num_countries",
    "z_num_devices", "z_num_actions", "z_num_resource_types", "z_off_hours", "z_active_minutes"
]


client = bigquery.Client(
    project=PROJECT_ID,
    location="EU"    
)
query = f"""
    SELECT
        user_id,
        date,
        {", ".join(FEATURES)}
    FROM `{PROJECT_ID}.{DATASET_ID}.{TABLA_ORIGEN}`
"""
print("Leyendo z_scores")
df = client.query(query).to_dataframe()



#Limpiamos los nulos
X = df[FEATURES].fillna(0)                     
X_scaled = RobustScaler().fit_transform(X)      


#Modelo IsolationForest (100 arboles de decision aleatorios, aproximadamente 5% de los datos son anomalía, fija semilla para ser reproducible)
model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
#No supervisado(no etiquetas), entrena modelo con todos los datos
model.fit(X_scaled)                              

#Devuelve negativos para anomalias, lo demás positivos
#Invertimos el valor, mayor interpretabilidad -> valores mayores, mayor nivel de anomalía
raw = -model.decision_function(X_scaled)

#Score normalizado [0, 1] donde 1 = más anómalo
if raw.max() == raw.min():
    score = np.zeros(len(raw))
else:
    score = (raw - raw.min()) / (raw.max() - raw.min())


#Construir tabla de salida y sus campos
result = df[["user_id", "date"]].copy()
result["ml_score"]      = score.round(6)
result["ml_is_anomaly"] = (score >= 0.45).astype(int)
#División en los tres campos (LOW<0.45, 0.45<MEDIUM<0.70, 0.70<HIGH)
result["ml_risk_level"] = pd.cut(
    score,
    bins=[-np.inf, 0.45, 0.70, np.inf], 
    labels=["LOW", "MEDIUM", "HIGH"]
).astype(str)


#Exportar
destination = f"{PROJECT_ID}.{DATASET_ID}.{TABLA_DEST}"
job = client.load_table_from_dataframe(
    result,
    destination,
    job_config=bigquery.LoadJobConfig(write_disposition="WRITE_TRUNCATE"),
)
job.result()

print("Tabla creada correctamente")