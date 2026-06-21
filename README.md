# PortScanner 🔍

Escaneo de puertos **no invasivo pero efectivo**, diseñado para evitar detección y bloqueo por parte de los objetivos.

> **Advertencia:** Esta herramienta debe usarse **únicamente** en sistemas propios o con autorización explícita. El escaneo de puertos sin permiso puede violar leyes locales y términos de servicio.

## Características

- 🛡️ **TCP Connect scan** — Completa el handshake TCP (menos sospechoso que SYN scan)
- 🎲 **Orden aleatorio** — Los puertos se escanean en orden pseudoaleatorio para evitar patrones detectables
- ⏱️ **Delay + Jitter** — Pausas variables entre lotes para evitar rate-limiting
- 🧵 **Hilos configurables** — Control sobre el paralelismo (default: 10)
- 🏷️ **Detección de servicios** — Identifica servicios conocidos por puerto
- 📡 **Banner grabbing** — Captura banners de servicios (opcional)
- 🌐 **Soporta IPs y dominios** — Resolución DNS automática
- 🎯 **Rangos de puertos** — Formato flexible: `22,80,100-500`

## Instalación

```bash
git clone https://github.com/walterjaldin/portscanner.git
cd portscanner
chmod +x portscanner.py
```

Solo requiere la librería estándar de Python 3. **Sin dependencias externas.**

## Uso

### Escaneo básico

```bash
python3 portscanner.py -t scanme.nmap.org
```

### Puertos específicos

```bash
python3 portscanner.py -t 192.168.1.1 -p 22,80,443
```

### Rango de puertos con banner

```bash
python3 portscanner.py -t example.com -p 1-1024 --banner
```

### Modo sigilo máximo

```bash
python3 portscanner.py -t 10.0.0.1 --threads 3 --delay 3 --jitter 2 --timeout 3
```

### Mostrar todos los puertos (abiertos y cerrados)

```bash
python3 portscanner.py -t 192.168.1.1 -p 1-1000 -v
```

## Opciones

| Argumento | Descripción | Default |
|-----------|-------------|---------|
| `-t, --target` | IP o dominio a escanear | **requerido** |
| `-p, --ports` | Puertos a escanear (ej: `22,80,100-200`) | Puertos comunes (30) |
| `--timeout` | Timeout por puerto en segundos | `2.0` |
| `--delay` | Delay base entre lotes en segundos | `1.0` |
| `--jitter` | Variación aleatoria adicional en segundos | `0.5` |
| `--threads` | Hilos simultáneos | `10` |
| `--banner` | Capturar banners de servicios | off |
| `-v, --verbose` | Mostrar también puertos cerrados | off |

## Cómo evita la detección

1. **TCP Connect (no SYN scan)** — Muchos IDS/IPS detectan SYN scans incompletos. Al completar el handshake, el tráfico parece más legítimo.
2. **Orden aleatorio** — El escaneo secuencial de puertos es fácilmente detectable. El orden aleatorio rompe ese patrón.
3. **Delay + Jitter** — Las peticiones no siguen un intervalo fijo. El componente aleatorio (jitter) hace que el tráfico parezca más orgánico.
4. **Hilos limitados** — Evita saturar la conexión o generar picos de tráfico sospechosos.

## Puertos comunes por defecto

FTP(21), SSH(22), Telnet(23), SMTP(25), DNS(53), HTTP(80), POP3(110), RPC(111), MSRPC(135), NetBIOS(139), IMAP(143), HTTPS(443), SMB(445), IMAPS(993), POP3S(995), MSSQL(1433), Oracle(1521), NFS(2049), MySQL(3306), RDP(3389), PostgreSQL(5432), VNC(5900), WinRM(5985-5986), Redis(6379), HTTP-Proxy(8080), HTTPS-Alt(8443), MongoDB(27017), y más.

## Licencia

[MIT](LICENSE)
