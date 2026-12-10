import sys

from mysql.connector import Error as DatabaseError

from database import save_scan
from modules.dns_lookup import dns_lookup
from modules.ip_lookup import analyze_ip
from modules.tls_lookup import tls_lookup
from modules.whois_lookup import whois_lookup
from validator import validate_domain


def main():
    print("======== OSINT Toolkit ========")
    print("Made by MarkDevBrasil")

    try:
        domain = validate_domain(input("Digite o domínio: "))
        dns_results = dns_lookup(domain)
        ipv4_records = dns_results.get("A")
        results = {
            "DNS": dns_results,
            "WHOIS": whois_lookup(domain),
            "TLS": tls_lookup(domain),
            "IP": [analyze_ip(ip) for ip in ipv4_records] if isinstance(ipv4_records, list) else [],
        }
        scan_id = save_scan(domain, results)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    except DatabaseError as error:
        print(f"Erro no banco de dados: {error}", file=sys.stderr)
        return 1
    except EOFError:
        print("Nenhum domínio foi informado.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInvestigação cancelada.", file=sys.stderr)
        return 130

    print(f"Investigação concluída. ID: {scan_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
