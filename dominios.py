import requests
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

# --- Colores para la terminal ---
class Colores:
    OK = '\033[92m'
    WARNING = '\033[93m'
    ERROR = '\033[91m'
    RESET = '\033[0m'

# ----------- MÉTODOS DE ENUMERACIÓN -----------

def crtsh_enum(domain):
    print(f"{Colores.OK}[*] Buscando en crt.sh...{Colores.RESET}")
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    subdomains = set()
    try:
        resp = requests.get(url, timeout=30)
        resp.raise_for_status()
        for entry in resp.json():
            nombre = entry.get("name_value")
            if nombre:
                for sub in nombre.split('\n'):
                    if sub.endswith(domain):
                        subdomains.add(sub.lower().strip())
    except Exception as e:
        print(f"{Colores.WARNING}[!] Error crt.sh: {e}{Colores.RESET}")
    return subdomains

def hackertarget_enum(domain):
    print(f"{Colores.OK}[*] Buscando en HackerTarget...{Colores.RESET}")
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    subdomains = set()
    try:
        resp = requests.get(url, timeout=30)
        if "error" not in resp.text.lower():
            for line in resp.text.splitlines():
                sub = line.split(',')[0].strip().lower()
                if sub.endswith(domain):
                    subdomains.add(sub)
    except Exception as e:
        print(f"{Colores.WARNING}[!] Error HackerTarget: {e}{Colores.RESET}")
    return subdomains

def threatcrowd_enum(domain):
    print(f"{Colores.OK}[*] Buscando en ThreatCrowd...{Colores.RESET}")
    url = f"https://threatcrowd.org/searchApi/v2/domain/report/?domain={domain}"
    subdomains = set()
    try:
        resp = requests.get(url, timeout=30, verify=False)  # Ignora SSL
        # Intentar cargar JSON, si no, ignorar
        try:
            data = resp.json()
            if "subdomains" in data:
                for sub in data["subdomains"]:
                    if sub.endswith(domain):
                        subdomains.add(sub.lower())
        except ValueError:
            print(f"{Colores.WARNING}[!] ThreatCrowd no devolvió JSON válido.{Colores.RESET}")
    except Exception as e:
        print(f"{Colores.WARNING}[!] Error ThreatCrowd: {e}{Colores.RESET}")
    return subdomains

# ----------- VALIDAR SUBDOMINIOS Y ANALIZAR TLS/SSL -----------

def analizar_subdominio(sub):
    info = {
        "subdominio": sub,
        "http": False,
        "https": False,
        "malas_practicas": 0,
        "certificado_valido": True,
        "tls_version": None
    }

    # Revisar HTTP
    try:
        r = requests.get(f"http://{sub}", timeout=5)
        info["http"] = True
        info["malas_practicas"] += 1  # HTTP inseguro
    except:
        pass

    # Revisar HTTPS y certificado
    try:
        context = ssl.create_default_context()
        with socket.create_connection((sub, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=sub) as ssock:
                info["https"] = True
                info["tls_version"] = ssock.version()
                cert = ssock.getpeercert()
                # Verificar expiración
                fecha_exp = datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z")
                if fecha_exp < datetime.utcnow():
                    info["malas_practicas"] += 1
                    info["certificado_valido"] = False
    except ssl.SSLError:
        info["https"] = True
        info["malas_practicas"] += 1  # certificado inválido
        info["certificado_valido"] = False
    except:
        pass

    return info

# ----------- PROGRAMA PRINCIPAL -----------

if __name__ == "__main__":
    dominio = "utp.ac.pa"
    print(f"{Colores.OK}[+] Iniciando enumeración para: {dominio}{Colores.RESET}\n")

    # Obtener subdominios
    subdominios = set()
    subdominios.update(crtsh_enum(dominio))
    subdominios.update(hackertarget_enum(dominio))
    subdominios.update(threatcrowd_enum(dominio))

    print(f"\n{Colores.OK}[+] Total subdominios encontrados: {len(subdominios)}{Colores.RESET}\n")

    # Analizar subdominios en paralelo
    print(f"{Colores.OK}[*] Analizando subdominios y TLS/SSL...{Colores.RESET}")
    resultados = []

    with ThreadPoolExecutor(max_workers=20) as executor:
        resultados = list(executor.map(analizar_subdominio, subdominios))

    # Guardar resultados completos
    with open("subdominios_utp_analizados.txt", "w") as f:
        for r in resultados:
            f.write(f"{r}\n")

 # Seleccionar los 25 peores según malas prácticas
peores = sorted(resultados, key=lambda x: x["malas_practicas"], reverse=True)[:25]

print(f"\n{Colores.ERROR}[+] Los 25 subdominios con peor seguridad:{Colores.RESET}")
for idx, r in enumerate(peores, 1):
    print(f"{idx}. {r['subdominio']}")
    print(f"   HTTP: {r['http']}, HTTPS: {r['https']}, Certificado válido: {r['certificado_valido']}, TLS: {r['tls_version']}, Malas prácticas: {r['malas_practicas']}")

# Guardar los 25 peores
with open("subdominios_utp_peores.txt", "w") as f:
    for r in peores:
        f.write(f"{r}\n")


    print(f"\n{Colores.OK}[+] Resultados guardados en archivos:{Colores.RESET}")
    print(" - subdominios_utp_analizados.txt (todos los subdominios analizados)")
    print(" - subdominios_utp_peores.txt (25 subdominios con peor seguridad)")
