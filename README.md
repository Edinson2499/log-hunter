# 🔎 loghunter

Herramienta en Python que analiza logs de **SSH, sudo y servidores web (Apache/Nginx)**, detecta patrones de ataque, los mapea a **MITRE ATT&CK** y genera un reporte listo para un analista SOC. Opcionalmente consulta la reputación de las IPs atacantes en **AbuseIPDB** y **VirusTotal**.

Solo usa la librería estándar de Python: sin dependencias, funciona en Linux, macOS y Windows.

<!-- TODO: graba un GIF de 10 s corriendo `loghunter demo` y `loghunter analyze` -->

```
$ loghunter analyze auth.log access.log --year 2026
Hallazgos: 🔴 crítica: 3  🟠 alta: 5  🟡 media: 5  🔵 baja: 0

🔴 [CRÍTICA] SSH-003 Acceso exitoso después de múltiples fallos — 203.0.113.45
   48 fallos desde 203.0.113.45 y luego acceso exitoso como 'deploy' (password). Posible cuenta
   comprometida. Después del acceso, 'deploy' ejecutó 4 comandos con sudo.
   MITRE: T1110, T1078 | 2026-11-30 02:14:00 → 2026-11-30 02:17:19
   ➜ Tratar como incidente: confirmar con el dueño de 'deploy', cambiar su contraseña, cerrar sus
     sesiones, revisar los comandos ejecutados y bloquear la IP.

🔴 [CRÍTICA] WEB-001 Ataque web: Inyección SQL — 198.51.100.77
   4 peticiones con patrones de Inyección SQL desde 198.51.100.77. 1 respuesta 200: revisar si el
   ataque tuvo éxito.
...
```

📄 **Reporte completo de ejemplo:** [`examples/reporte.md`](examples/reporte.md), generado a partir de los logs en [`examples/`](examples/).

## 🎯 Qué detecta

| Regla | Detección | Severidad | MITRE ATT&CK |
|---|---|---|---|
| SSH-001 | Fuerza bruta: muchos fallos desde una IP en una ventana corta | media / alta | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| SSH-002 | Password spraying: una IP probando muchos usuarios distintos | alta | [T1110.003](https://attack.mitre.org/techniques/T1110/003/), [T1087](https://attack.mitre.org/techniques/T1087/) |
| **SSH-003** | **Acceso exitoso después de fallos**: posible cuenta comprometida, más los comandos sudo que ejecutó después | **crítica** | [T1110](https://attack.mitre.org/techniques/T1110/), [T1078](https://attack.mitre.org/techniques/T1078/) |
| SSH-004 | Inicio de sesión directo como root | alta | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) |
| SUDO-001 | Intentos fallidos de escalar privilegios con sudo | media | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) |
| WEB-001 | Payloads de inyección SQL, XSS, path traversal, inyección de comandos y Log4Shell (decodifica URL doble) | alta, o **crítica** si la petición respondió 2xx | [T1190](https://attack.mitre.org/techniques/T1190/) y otras |
| WEB-002 | Herramientas de escaneo (sqlmap, nikto, gobuster, nuclei…) | media | [T1595](https://attack.mitre.org/techniques/T1595/) |
| WEB-003 | Ráfaga de errores 404 (enumeración de directorios) | media | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) |

Cada hallazgo incluye la **evidencia** (archivo, número de línea y línea original) y una **recomendación** concreta.

## 🚀 Uso

```bash
git clone https://github.com/<tu-usuario>/log-hunter.git
cd log-hunter
python -m venv .venv && source .venv/bin/activate     # en Windows: .venv\Scripts\activate
pip install -e ".[dev]"

loghunter demo                                         # crea logs de ejemplo en samples/
loghunter analyze samples/auth.log samples/access.log --year 2026
```

Opciones útiles:

```bash
# Reporte en Markdown + IOCs en CSV
loghunter analyze auth.log access.log --format md --out reporte.md --iocs iocs.csv

# Ignorar la red interna y solo mostrar lo grave
loghunter analyze auth.log --allow 10.0.0.0/8 192.168.0.0/16 --min-severity alta

# Para automatizar (cron, CI): sale con código 2 si hay hallazgos críticos
loghunter analyze /var/log/auth.log --fail-on crítica

# JSON para integrarlo con otras herramientas
loghunter analyze access.log --format json
```

### Con tus propios logs (en tu servidor o máquina virtual)

```bash
sudo cp /var/log/auth.log ./auth.log                    # Debian/Ubuntu (en RHEL/Fedora: /var/log/secure)
sudo journalctl -u ssh --since "7 days ago" > ssh.log   # si tu sistema usa journald
sudo cp /var/log/nginx/access.log ./access.log
loghunter analyze auth.log access.log
```

> Si expones una máquina virtual con SSH a internet, en pocas horas tendrás intentos reales de fuerza bruta para analizar. Hazlo solo en una máquina **sin datos importantes** y con un usuario de contraseña fuerte.

### Enriquecimiento de IOCs

```bash
export ABUSEIPDB_API_KEY=...     # cuenta gratuita en abuseipdb.com   (PowerShell: $env:ABUSEIPDB_API_KEY="...")
export VT_API_KEY=...            # cuenta gratuita en virustotal.com
loghunter analyze auth.log --enrich --format md --out reporte.md
```

- **No consulta IPs privadas ni reservadas**: no tiene sentido y filtraría información de tu red interna.
- **Caché local de 24 h** (`.cache/enrichment.json`) para cuidar las cuotas gratuitas.
- **Respeta el límite de VirusTotal** (4 consultas por minuto en el plan gratuito).
- Si una API falla o se agota la cuota, el análisis continúa y el reporte indica el error.
- Las llaves solo se leen de variables de entorno: nunca van en el código ni en la caché (hay un test que lo verifica).

Las IPs atacantes de los logs de ejemplo están en rangos reservados para documentación (RFC 5737), así que el enriquecimiento las omite a propósito. Pruébalo con tus propios logs.

## 🏗️ Diseño

```mermaid
flowchart LR
    A[auth.log / secure / journalctl] --> P[Parsers]
    B[access.log Apache/Nginx] --> P
    P --> E[Eventos normalizados]
    E --> R[8 reglas de detección<br/>ventanas deslizantes]
    R --> F[Hallazgos + MITRE + evidencia]
    F -.->|--enrich| X[AbuseIPDB / VirusTotal<br/>con caché]
    F --> O[Consola · Markdown · JSON · CSV de IOCs]
```

- **Ventanas deslizantes**: "5 fallos" no significa nada sin contexto de tiempo. 5 fallos en 5 minutos es un ataque; 5 en una semana es alguien que olvida su contraseña. Los umbrales son configurables.
- **Correlación entre eventos**: SSH-003 junta fallos, acceso exitoso y comandos sudo posteriores del mismo usuario. Así el analista ve la historia completa del incidente, no solo alertas sueltas.
- **Parsers robustos**: soportan syslog clásico e ISO 8601, IPv6, saltos de línea de Windows, el cambio de año (los logs de syslog no traen el año) y meses en inglés aunque el sistema esté en español.
- **Severidad según el resultado**: un intento de inyección SQL que recibió `200` es más urgente que uno que recibió `500`.

## 🧪 Tests

```bash
pytest -q    # 39 tests, sin internet (las APIs se simulan)
```

Cubren cada parser, cada regla con casos positivos y negativos (incluido que el tráfico normal **no** genere alertas), los límites de las ventanas de tiempo, la allowlist con CIDR, la caché y los errores de las APIs, y una prueba de punta a punta de la CLI.

## ⚠️ Limitaciones

- Es detección por firmas y umbrales: un atacante lento (un intento por hora) o con payloads ofuscados puede pasar desapercibido.
- Los patrones web generan falsos positivos en apps donde los usuarios escriben SQL o HTML legítimamente.
- No procesa logs de Windows (EVTX) ni de firewalls.
- Para volúmenes grandes en producción conviene un SIEM (Wazuh, Elastic, Splunk). Esta herramienta sirve para triage rápido y aprendizaje.

## 🗺️ Próximos pasos

- [ ] Exportar las reglas a formato **Sigma**
- [ ] Detectar persistencia en los comandos posteriores al acceso (`useradd`, `crontab`, llaves SSH nuevas)
- [ ] Soporte para eventos de Windows (4625/4624) exportados a JSON
- [ ] Geolocalización de IPs y detección de "viaje imposible"

## ⚖️ Uso ético

Analiza solo logs de sistemas que te pertenecen o que tienes autorización para revisar. Los logs pueden contener datos personales (usuarios, IPs): no los publiques sin anonimizarlos.
