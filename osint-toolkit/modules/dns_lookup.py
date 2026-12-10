import dns.exception
import dns.resolver


def dns_lookup(domain):
    records = ["A", "AAAA", "MX", "NS", "TXT"]
    results = {}

    for record in records:
        try:
            answers = dns.resolver.resolve(domain, record, lifetime=5)
            results[record] = [str(answer) for answer in answers]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            results[record] = []
        except dns.exception.DNSException as error:
            results[record] = {"erro": str(error)}

    return results
