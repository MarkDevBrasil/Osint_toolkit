import ipaddress


def analyze_ip(ip):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return {"ip": ip, "error": "Invalid IP address"}

    return {
        "ip": str(address),
        "version": address.version,
        "is_private": address.is_private,
        "is_global": address.is_global,
        "is_multicast": address.is_multicast,
    }
