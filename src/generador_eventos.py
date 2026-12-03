from pathlib import Path
import random
import csv
from datetime import datetime, timezone, timedelta

random.seed(42)                                                                                             #Reproducirlo idéntico


#CONSTANTES PRINCIPALES

USERS = [f"user_{i:02d}" for i in range(20)]                                                                #Generación de -----> 20 USUARIOS
DAYS = 14                                                                                                   #Simulación de -----> 14 DIAS
START_DATE = datetime(2026, 1, 20, tzinfo = timezone.utc)                                                   #Fijar fecha de inicio (FORMATO UTC)

PAIS_BASE = "ES"                                                                                            #Actividad normal -----> España "ES"
PAISES_CERCANOS = ["FR", "PT", "IT"]                                                                        #Pais cercano -----> posibles "nuevo pais" en Europa
PAISES_LEJANOS = ["US", "JP", "AU"]                                                                         #Pais lejano -----> anomalia fuerte

SERVICE_ACCOUNTS = [f"sa_{i:02d}@tfg-anomaly-detection.gserviceaccount.com" for i in range (6)]             #Generación de CUENTAS DE SERVICIO
PROB_SERVICE_ACCOUNTS = 0.10                                                                                #PORCENTAJE realista SA
PROB_CAMBIO_IP = 0.05

ACCIONES_HUMANAS = [                                                                                        #Formato (event_type, action, resource_type, cantidad(realista))  
    ("auth", "login", "iam", 8),                                                                            #Acciones ponderadas por tipo de actividad
    ("auth", "login_failed", "iam", 1),
    ("data", "read", "bigquery", 45),
    ("data", "list", "storage", 20),
    ("data", "download", "storage", 10),
    ("data", "query", "bigquery", 10),
    ("admin", "update", "iam", 1),
    ("other", "call", "other", 2)
]

ACCIONES_SA = [                                                                                              #Sin loging humano                                                                                           
    ("data", "read", "bigquery", 25),
    ("data", "list", "storage", 20),
    ("data", "download", "storage", 10),
    ("data", "query", "bigquery", 40),
    ("other", "call", "other", 5)
]

PROB_ANOMALIAS_SIMPLES = 0.03                                                                               #TASA de anomalias simples 
CASOS_POR_TIPO = 3                                                                                          #NUMERO de casos especiales por dataset
FRACCION_EVENTOS_ANOMALOS_EN_PICO = 0.15                                                                    #PORCENTAJE de eventos añadidos en un pico de actividad que se marcan explicitamente como anómalos 
#el resto permanecen sin marcar, no todos los eventos individuales son sospechosos
PROB_NEW_DEVICE_ONLY = 0.70   # 70%: solo dispositivo nuevo
PROB_NEW_COUNTRY_ONLY = 0.20  # 20%: solo país nuevo

PREFIJOS_IP = {
    "ES": [(34, 175), (35, 187)],
    "FR": [(35, 180), (34, 155)], "PT": [(35, 189)], "IT": [(34, 90)],
    "US": [(34, 201), (35, 190)], "JP": [(34, 146)], "AU": [(34, 116)]  
}


#VARIABLES GLOBALES

event_id = 0
contador_casos = 0
filas = []
timestamps_usados = {}
ips_usuario_dia = {}



def formatear_timestamp_utc(ts):                                                                            #Convertir el datetime a formato UTC: Y-m-d h:m:s (a un string para el csv)
    ts_utc = ts.astimezone(timezone.utc)
    ts_utc = ts_utc.replace(microsecond=0)
    return ts_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

def convertir_timestamp_desde_utc(texto):                                                                   #Convertir string a datatime
    fecha = datetime.strptime(texto, "%Y-%m-%dT%H:%M:%SZ")
    fecha = fecha.replace(tzinfo=timezone.utc)
    return fecha


def elegir_accion_ponderada(lista_acciones):                                                                #Selecciona una acción teniendo en cuenta su cantidad/total de logs
    lista_acciones_repetidas = []

    for e in lista_acciones:
        cantidad = e[3]
        lista_acciones_repetidas.extend([e] * cantidad)

    event_type, action, resource_type, cantidad = random.choice(lista_acciones_repetidas)
    return event_type, action, resource_type
    

def generar_ip(pais):
    prefijos = PREFIJOS_IP.get(pais, [(100, 64)])
    a, b = random.choice(prefijos)
    return f"{a}.{b}.{random.randint(0, 255)}.{random.randint(1, 254)}"

def obtener_ip_usuario_dia(usuario, fecha_iso, pais, forzar_nueva=False):
    clave = (usuario, fecha_iso)
    
    if forzar_nueva or clave not in ips_usuario_dia:
        nueva_ip = generar_ip(pais)
        ips_usuario_dia[clave] = nueva_ip
        return nueva_ip
    
    if random.random() < PROB_CAMBIO_IP:
        return generar_ip(pais)
    
    return ips_usuario_dia[clave]

def generar_dispositivo(nuevo=False):
    return f"dev_{random.randint(10, 25):02d}" if nuevo else f"dev_{random.randint(0, 2):02d}"

def generar_bytes(accion):
    if accion == "download":
        return random.randint(50_000, 5_000_000)
    if accion == "download_small":
        return random.randint(10_000, 200_000)
    return 0


def timestamp_unico(usuario, fecha, hora_base):                                                                 #Mismo usuario no tenga dos eventos en el mismo segundo
    clave = (usuario, fecha.isoformat())                                                                          #Control temporal filtrando por usuario y día 
    if clave not in timestamps_usados:                                                                          #Comprobando timestamps generados y ajustandolo para evitar colisión 
        timestamps_usados[clave] = set()

    ts = hora_base
    for _ in range(100):                                                                                        #Limitamos el número de intentos por eficiencia
        tiempo_a_str = ts.strftime("%H:%M:%S")
        if tiempo_a_str not in timestamps_usados[clave]:
            timestamps_usados[clave].add(tiempo_a_str)
            return ts
        ts += timedelta(seconds=random.randint(1, 59))
    return ts


def crear_evento(usuario, ts, tipo_entidad, tipo_evento, accion, 
                 recurso, pais, dispositivo, ip=None, es_anomalia=False, tipo_anomalia=None, caso_id=None):              #Funcion central de generación de eventos (registros sintéticos)
    global event_id
    fecha_iso = ts.date().isoformat()
    
    if ip is None:
        ip = obtener_ip_usuario_dia(usuario, fecha_iso, pais)

    evento = {
        "Id": f"evt_{event_id:08d}",
        "timestamp": formatear_timestamp_utc(ts),
        "date": ts.date().isoformat(),
        "user_id": usuario,
        "entity_type": tipo_entidad,
        "event_type": tipo_evento,
        "action": accion,
        "resource_type": recurso,
        "country": pais,
        "ip": ip,
        "device_id": dispositivo,
        "bytes": generar_bytes(accion),
        "is_anomaly": "true" if es_anomalia else "false",
        "anomaly_type_ref": tipo_anomalia or "",
        "case_id": caso_id or ""
    }
    event_id += 1
    filas.append(evento)
    return evento




def obtener_contexto_usuario(usuario, fecha):                                                                   #Obtiene país y dispositivo típicos de un usuario en una fecha 
    for fila in filas:                                                                                          #Monitorizar patrones habituales de comportamiento y detectar desviaciones
        if fila["user_id"] == usuario and fila["date"] == fecha and fila["entity_type"] == "human":
            return fila["country"], fila["device_id"]
    return PAIS_BASE, generar_dispositivo()


def nuevo_caso_id(prefijo):                                                                                     #Crear identificador para cada caso de un incidente, con el prefijo que lo clasifica
    global contador_casos
    contador_casos += 1
    return f"{prefijo}_{contador_casos:03d}"



def generar_eventos_base():
    for dia in range(DAYS):
        inicio_dia = START_DATE + timedelta(days=dia)
        fecha_iso = inicio_dia.date().isoformat()

        for usuario in USERS:
            dispositivo = generar_dispositivo()
            num_eventos = random.randint(30, 80)

            ip_base = obtener_ip_usuario_dia(usuario, fecha_iso, PAIS_BASE, forzar_nueva=True)

            hora_login = inicio_dia.replace(                            #Primer login de la mañana 
                hour = random.randint(7, 11),
                minute = random.randint(0, 25),
                second = random.randint(0, 59)
            )
            ts_login = timestamp_unico(usuario, inicio_dia.date(), hora_login)
            crear_evento(usuario, ts_login, "human", "auth", "login", "iam", PAIS_BASE, dispositivo, ip_base)

            for _ in range(num_eventos - 1):                            #Eventos aleatorios del día 
                hora_general = inicio_dia.replace(
                    hour = random.randint(8, 20),
                    minute = random.randint(0, 59),
                    second = random.randint(0, 59)
                )
                ts = timestamp_unico(usuario, inicio_dia.date(), hora_general)

                if random.random() < PROB_SERVICE_ACCOUNTS:             #SA o Humano
                    tipo_entidad = "service_account"
                    actor = random.choice(SERVICE_ACCOUNTS)
                    tipo_evento, accion, recurso = elegir_accion_ponderada(ACCIONES_SA)
                    disp = "sa_client"
                    ip_sa = obtener_ip_usuario_dia(actor, fecha_iso, PAIS_BASE)
                    crear_evento(actor, ts, tipo_entidad, tipo_evento, accion, 
                               recurso, PAIS_BASE, disp, ip=ip_sa)
                else:
                    tipo_entidad = "human"
                    actor = usuario
                    tipo_evento, accion, recurso = elegir_accion_ponderada(ACCIONES_HUMANAS)
                    disp = dispositivo
                    if accion in ("login", "login_failed"):
                        tipo_evento, accion, recurso = ("data", "read", "bigquery")

                    crear_evento(actor, ts, tipo_entidad, tipo_evento, accion, 
                               recurso, PAIS_BASE, disp)


#INYECCIONES

def inyectar_escalada_privilegios():
    for _ in range(CASOS_POR_TIPO):
        usuario = random.choice(USERS)
        dia = random.randint(0, DAYS - 1)
        inicio_dia = START_DATE + timedelta(days=dia)
        fecha_iso = inicio_dia.date().isoformat()
        pais, dispositivo = obtener_contexto_usuario(usuario, inicio_dia.date().isoformat())
        caso = nuevo_caso_id("priv_esc")

        ip_secuencia = obtener_ip_usuario_dia(usuario, fecha_iso, pais)

        base = inicio_dia.replace(hour=9, minute=0, second=0)
        secuencia = [
            (60, "auth", "login", "iam"),
            (120, "data", "read", "bigquery"),
            (180, "admin", "update", "iam"),
            (240, "admin", "grant_role", "iam")
        ]

        for offset, tipo_evento, accion, recurso in secuencia:
            ts = timestamp_unico(usuario, inicio_dia.date(), base + timedelta(seconds=offset))
            crear_evento(usuario, ts, "human", tipo_evento, accion, recurso, pais, dispositivo, ip_secuencia, True, "privilege_escalation_sequence", caso)


def inyectar_pico_actividad():
    for _ in range(CASOS_POR_TIPO):
        usuario = random.choice(USERS)
        dia = random.randint(0, DAYS - 1)
        inicio_dia = START_DATE + timedelta(days=dia)
        fecha_iso = inicio_dia.date().isoformat()
        pais, dispositivo = obtener_contexto_usuario(usuario, inicio_dia.date().isoformat())
        caso = nuevo_caso_id("spike")

        ip_pico = obtener_ip_usuario_dia(usuario, fecha_iso, pais)

        actuales = sum(1 for f in filas if f["user_id"] == usuario and 
                      f["date"] == fecha_iso and f["entity_type"] == "human")
        num_añadidos = max(0, 300 - actuales)

        anomalos_marcados = set(random.sample(range(num_añadidos), int(num_añadidos * FRACCION_EVENTOS_ANOMALOS_EN_PICO)))      #Se marcan el 15% de los eventos con este caso

        for j in range(num_añadidos):
            tipo_evento, accion, recurso = random.choice([
                ("data", "read", "bigquery"),
                ("data", "list", "storage"),
                ("data", "query", "bigquery")
            ])
            base = inicio_dia.replace(hour=9, minute=5, second=0)
            ts = timestamp_unico(usuario, inicio_dia.date(), base + timedelta(seconds=j))

            es_anom = j in anomalos_marcados
            crear_evento(usuario, ts, "human", tipo_evento, accion, recurso, pais, dispositivo, ip_pico, es_anom, "activity_spike_user_day" if es_anom else None, caso)


def inyectar_rafaga_logins_fallidos():
    for _ in range(CASOS_POR_TIPO):
        usuario = random.choice(USERS)
        dia = random.randint(0, DAYS - 1)
        inicio_dia = START_DATE + timedelta(days=dia)
        pais, dispositivo = obtener_contexto_usuario(usuario, inicio_dia.date().isoformat())
        caso = nuevo_caso_id("fail_burst")

        ip_atacante = generar_ip(pais)

        base = inicio_dia.replace(hour=10, minute=0, second=0)
        for j in range(10):
            ts = timestamp_unico(usuario, inicio_dia.date(), base + timedelta(seconds=j))
            crear_evento(usuario, ts, "human", "auth", "login_failed", "iam", pais, dispositivo, ip_atacante, True, "failed_login_burst", caso)


def inyectar_rafaga_descargas():
    for _ in range(CASOS_POR_TIPO):
        usuario = random.choice(USERS)
        dia = random.randint(0, DAYS - 1)
        inicio_dia = START_DATE + timedelta(days=dia)
        fecha_iso = inicio_dia.date().isoformat()
        pais, dispositivo = obtener_contexto_usuario(usuario, inicio_dia.date().isoformat())
        caso = nuevo_caso_id("small_downl")

        ip_descarga = obtener_ip_usuario_dia(usuario, fecha_iso, pais)

        base = inicio_dia.replace(hour=15, minute=0, second=0)
        for j in range(40):
            ts = timestamp_unico(usuario, inicio_dia.date(), base + timedelta(seconds=j))
            crear_evento(usuario, ts, "human", "data", "download_small", "storage", pais, dispositivo, ip_descarga, True, "burst_small_downloads", caso)


def inyectar_login_lejano():
    for _ in range(CASOS_POR_TIPO):
        usuario = random.choice(USERS)
        dia = random.randint(0, DAYS - 1)
        inicio_dia = START_DATE + timedelta(days=dia)
        _, dispositivo = obtener_contexto_usuario(usuario, inicio_dia.date().isoformat())
        caso = nuevo_caso_id("far_login")
        pais_lejano = random.choice(PAISES_LEJANOS)

        ip_lejana = generar_ip(pais_lejano)

        pais_lejano = random.choice(PAISES_LEJANOS)
        base = inicio_dia.replace(hour=20, minute=0, second=0)
        ts = timestamp_unico(usuario, inicio_dia.date(), base)
        crear_evento(usuario, ts, "human", "auth", "login", "iam", pais_lejano, dispositivo, ip_lejana, True, "login_from_far_country", caso)


def inyectar_viaje_imposible():
    for _ in range(CASOS_POR_TIPO):
        usuario = random.choice(USERS)
        dia = random.randint(0, DAYS - 1)
        inicio_dia = START_DATE + timedelta(days=dia)
        _, dispositivo = obtener_contexto_usuario(usuario, inicio_dia.date().isoformat())
        caso = nuevo_caso_id("impossible")

        dispositivo_nuevo = generar_dispositivo(nuevo=True)
        while dispositivo_nuevo == dispositivo:
            dispositivo_nuevo = generar_dispositivo(nuevo=True)

        pais1, pais2 = random.sample(PAISES_LEJANOS, 2)

        ip1 = generar_ip(pais1)
        ip2 = generar_ip(pais2)

        hora = random.randint(8, 20)
        minuto = random.randint(0, 54)
        segundo = random.randint(0, 59)
        base = inicio_dia.replace(hour=hora, minute=minuto, second=segundo)

        ts1 = timestamp_unico(usuario, inicio_dia.date(), base)
        crear_evento(usuario, ts1, "human", "auth", "login", "iam", pais1, dispositivo, ip1, True, "impossible_travel", caso)

        ts2 = timestamp_unico(usuario, inicio_dia.date(), base + timedelta(seconds=300))
        crear_evento(usuario, ts2, "human", "auth", "login", "iam", pais2, dispositivo_nuevo, ip2, True, "impossible_travel", caso)


def inyectar_anomalias_simples():
    total = len(filas)
    candidatos = [i for i, f in enumerate(filas) if f["is_anomaly"] == "false"]   #Lista de indices cand = [0, 2, 4, 5, 6, 12...]
    num_inyecciones = int(total * PROB_ANOMALIAS_SIMPLES)
    indices = random.sample(candidatos, min(num_inyecciones, len(candidatos)))

    for i in indices:
        fila = filas[i]
        tipo_anomalia = random.choice([
            "new_country_or_device", 
            "off_hours_activity",
            "burst_activity"
        ])

        fila["is_anomaly"] = "true"
        fila["anomaly_type_ref"] = tipo_anomalia

        if tipo_anomalia == "new_country_or_device":
            r = random.random()
            if r < PROB_NEW_DEVICE_ONLY:
                fila["device_id"] = generar_dispositivo(nuevo=True)
                fila["ip"] = generar_ip(fila["country"])

            elif r < PROB_NEW_DEVICE_ONLY + PROB_NEW_COUNTRY_ONLY:
                fila["country"] = random.choice(PAISES_CERCANOS)
                fila["ip"] = generar_ip(fila["country"])

            else:
                fila["country"] = random.choice(PAISES_CERCANOS)
                fila["device_id"] = generar_dispositivo(nuevo=True)
                fila["ip"] = generar_ip(fila["country"])
        
        elif tipo_anomalia == "off_hours_activity":
            ts = convertir_timestamp_desde_utc(fila["timestamp"])
            ts = ts.replace(hour=random.randint(0, 5), minute=random.randint(0, 59))
            fila["timestamp"] = formatear_timestamp_utc(ts)
            fila["date"] = ts.date().isoformat()
            if random.random() < 0.3:                                               #30% cambio de IP en horario nocturno
                fila["ip"] = generar_ip(fila["country"])
        
        elif tipo_anomalia == "burst_activity":
            fila["event_type"] = "data"
            fila["action"] = "download"
            fila["resource_type"] = "storage"
            fila["bytes"] = random.randint(50_000_000, 300_000_000)



#CSV
def exportar_csv(ruta=None):
    if ruta is None:
        ruta = Path(__file__).resolve().parent.parent / "data" / "eventos_generados.csv"    
    campos = [
        "Id", "timestamp", "date", "user_id", "entity_type",
        "event_type", "action", "resource_type", "country", "ip",
        "device_id", "bytes", "is_anomaly", "anomaly_type_ref", "case_id"
    ]

    with open(ruta, "w", newline="", encoding="utf-8") as f:
        escritor = csv.DictWriter(f, fieldnames=campos)
        escritor.writeheader()
        escritor.writerows(filas)

    print(f"\n CSV generado: {ruta}")
    print(f"Total eventos: {len(filas)}")
    print(f"IPs únicas generadas: {len(set(ips_usuario_dia.values()))}")

    conteo = {}
    for fila in filas:
        if fila["is_anomaly"] == "true":
            tipo = fila["anomaly_type_ref"]
            conteo[tipo] = conteo.get(tipo, 0) + 1
    
    print(f"\n Anomalías detectadas:")
    for tipo in sorted(conteo.keys()):
        print(f"    - {tipo}: {conteo[tipo]}")

    casos = len(set(f["case_id"] for f in filas if f["case_id"]))
    print(f"\n Casos únicos: {casos}")



#MAIN

def main():
    print("Generando eventos base...")
    generar_eventos_base()

    print("Inyectando anomalias complejas...")
    inyectar_escalada_privilegios()
    inyectar_pico_actividad()
    inyectar_rafaga_logins_fallidos()
    inyectar_rafaga_descargas()
    inyectar_login_lejano()
    inyectar_viaje_imposible()

    print("Inyectando anomalías simples...")
    inyectar_anomalias_simples()

    print("Exportando CSV...")
    exportar_csv()


if __name__ == "__main__":
    main()