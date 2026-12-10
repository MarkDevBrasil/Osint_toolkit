import re


DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def validate_domain(value):
    """Normaliza um domínio para uso nas consultas DNS, WHOIS e TLS."""
    try:
        domain = value.strip().encode("idna").decode("ascii").lower().removesuffix(".")
    except UnicodeError as error:
        raise ValueError("Digite um domínio válido, por exemplo example.com.") from error

    labels = domain.split(".")
    if (
        len(domain) > 253
        or len(labels) < 2
        or labels[-1].isdigit()
        or any(DOMAIN_LABEL.fullmatch(label) is None for label in labels)
    ):
        raise ValueError("Digite um domínio válido, por exemplo example.com.")

    return domain
