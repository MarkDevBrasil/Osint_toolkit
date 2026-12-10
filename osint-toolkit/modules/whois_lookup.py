import whois


def whois_lookup(domain):
    try:
        data = whois.whois(domain, quiet=True, ignore_socket_errors=False, timeout=10)
        return {
            "domain": data.get("domain_name"),
            "registrar": data.get("registrar"),
            "creation_date": _format_dates(data.get("creation_date")),
            "expiration_date": _format_dates(data.get("expiration_date")),
            "name_servers": data.get("name_servers"),
        }
    except Exception as error:
        return {"error": str(error)}


def _format_dates(value):
    if isinstance(value, list):
        return [str(date) for date in value]
    return str(value) if value is not None else None
