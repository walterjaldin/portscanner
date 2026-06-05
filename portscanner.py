#!/usr/bin/env python3
"""
PortScanner - Herramienta de escaneo de puertos no invasiva pero efectiva.
"""

import socket
import argparse
import sys
import time
import random
import ipaddress
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

BANNER = """
╔══════════════════════════════════════╗
║         PortScanner v1.0             ║
║   Escaneo no invasivo pero efectivo  ║
╚══════════════════════════════════════╝
"""

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPC",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    2049: "NFS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM-HTTP",
    5986: "WinRM-HTTPS",
    6379: "Redis",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    9000: "SonarQube",
    27017: "MongoDB",
}


def parse_ports(port_str):
    """Parse port string like '22,80,100-200' into a list of ports."""
    ports = []
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            try:
                start, end = map(int, part.split("-"))
                ports.extend(range(start, end + 1))
            except ValueError:
                print(f"  [!] Rango invalido: {part}")
                sys.exit(1)
        else:
            try:
                ports.append(int(part))
            except ValueError:
                print(f"  [!] Puerto invalido: {part}")
                sys.exit(1)
    return sorted(set(ports))


def scan_port(target, port, timeout, show_closed=False):
    """Escanea un puerto individual via TCP connect."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))
        sock.close()

        if result == 0:
            return port, "open", None

        if show_closed:
            return port, "closed", None

        return port, None, None
    except socket.gaierror:
        return port, "error", "DNS resolution failed"
    except (socket.timeout, ConnectionRefusedError, OSError) as e:
        if show_closed:
            return port, "closed", str(e)
        return port, None, None


def grab_banner(target, port, timeout):
    """Intenta obtener el banner del servicio (no invasivo)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((target, port))
        sock.send(b"\r\n")
        banner = sock.recv(2048).strip()
        sock.close()
        if banner:
            return banner.decode("utf-8", errors="ignore").strip()
        return None
    except Exception:
        return None


def scan_target(target, ports, timeout, delay, jitter, threads, show_closed, banner_grab):
    """Escanea los puertos de un objetivo."""
    print(f"\n  [>] Escaneando: {target}")
    print(f"  [>] Puertos: {len(ports)}")
    print(f"  [>] Inicio: {datetime.now().strftime('%H:%M:%S')}")
    print("  " + "-" * 40)

    random_ports = ports[:]
    random.shuffle(random_ports)

    open_ports = []
    scanned = 0

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {
            executor.submit(scan_port, target, port, timeout, show_closed): port
            for port in random_ports
        }

        for future in as_completed(futures):
            port = futures[future]
            try:
                p, status, error = future.result()
                scanned += 1

                if status == "open":
                    service = COMMON_PORTS.get(p, "Desconocido")
                    banner = None
                    if banner_grab:
                        banner = grab_banner(target, p, timeout)

                    line = f"  [+] PUERTO {p:>5}/tcp   {status.upper():<6}  {service}"
                    if banner:
                        line += f"  |  {banner[:80]}"
                    print(line)
                    open_ports.append(p)

                elif status == "closed" and show_closed:
                    service = COMMON_PORTS.get(p, "?")
                    print(f"  [-] PUERTO {p:>5}/tcp   {status.upper():<6}  {service}")

                elif status == "error":
                    print(f"  [!] PUERTO {p:>5}/tcp   ERROR  {error}")

            except Exception as e:
                print(f"  [!] Puerto {port}: {e}")

            # Delay + jitter entre lote de puertos para evitar deteccion
            if scanned % (threads * 2) == 0 and scanned < len(ports):
                sleep_time = delay + random.uniform(0, jitter)
                time.sleep(sleep_time)

    return target, open_ports


def sanitize_target(target):
    """Limpia el target eliminando protocolo, rutas, etc."""
    target = target.strip()
    # Eliminar protocolo (http://, https://, ftp://, etc.)
    if "://" in target:
        target = target.split("://", 1)[1]
    # Eliminar ruta despues del primer /
    if "/" in target:
        target = target.split("/", 1)[0]
    # Eliminar puerto explicito (ej: host:8080 -> host)
    if ":" in target:
        target = target.split(":", 1)[0]
    return target


def validate_target(target):
    """Valida que el target sea una IP o dominio valido."""
    target = sanitize_target(target)

    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        try:
            socket.gethostbyname(target)
            return target
        except socket.gaierror:
            print(f"  [!] No se pudo resolver el objetivo: {target}")
            sys.exit(1)


def resolve_target(target):
    """Resuelve un dominio a IP."""
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror:
        return target


def main():
    parser = argparse.ArgumentParser(
        description="PortScanner - Escaneo de puertos no invasivo y efectivo",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos:
  %(prog)s -t 192.168.1.1
  %(prog)s -t scanme.nmap.org -p 22,80,443
  %(prog)s -t 10.0.0.1 -p 1-1024 --delay 2
  %(prog)s -t example.com -p 22,80,100-500 --banner -v
        """,
    )

    parser.add_argument("-t", "--target", required=True, help="IP o dominio a escanear")
    parser.add_argument("-p", "--ports", default=None, help="Puertos a escanear (ej: 22,80,100-200). Default: comunes")
    parser.add_argument("--timeout", type=float, default=2.0, help="Timeout por puerto en segundos (default: 2.0)")
    parser.add_argument("--delay", type=float, default=1.0, help="Delay base entre lotes en segundos (default: 1.0)")
    parser.add_argument("--jitter", type=float, default=0.5, help="Jitter aleatorio adicional en segundos (default: 0.5)")
    parser.add_argument("--threads", type=int, default=10, help="Hilos simultaneos (default: 10)")
    parser.add_argument("--banner", action="store_true", help="Intentar capturar banners de servicios")
    parser.add_argument("-v", "--verbose", action="store_true", help="Mostrar puertos cerrados")
    parser.add_argument("--no-color", action="store_true", help="Deshabilitar colores (no implementado aun)")

    args = parser.parse_args()

    print(BANNER)

    target = validate_target(args.target)
    resolved = resolve_target(target)
    if resolved != target:
        print(f"  [i] Objetivo: {target} -> {resolved}")

    if args.ports:
        ports = parse_ports(args.ports)
    else:
        ports = list(COMMON_PORTS.keys())
        print(f"  [i] Usando {len(ports)} puertos comunes")

    print(f"  [i] Modo: sigiloso (delay={args.delay}s, jitter={args.jitter}s, threads={args.threads})")
    print(f"  [i] Inicio: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()

    start = time.time()
    target_res, open_ports = scan_target(
        resolved, ports, args.timeout, args.delay, args.jitter,
        args.threads, args.verbose, args.banner
    )
    elapsed = time.time() - start

    print("  " + "-" * 40)
    print(f"  [i] Escaneo completado en {elapsed:.2f}s")
    print(f"  [i] Puertos abiertos encontrados: {len(open_ports)}")

    if open_ports:
        print("\n  [*] Resumen de puertos abiertos:")
        for p in sorted(open_ports):
            service = COMMON_PORTS.get(p, "Desconocido")
            print(f"      {p:>5}/tcp  {service}")

    print()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n  [!] Escaneo interrumpido por el usuario")
        sys.exit(1)
