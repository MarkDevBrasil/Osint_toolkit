import socket
import ssl


def tls_lookup(domain):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=10) as connection:
            with context.wrap_socket(connection, server_hostname=domain) as secure_socket:
                cert = secure_socket.getpeercert()
                return {
                    "subject": cert.get("subject"),
                    "issuer": cert.get("issuer"),
                    "version": cert.get("version"),
                    "expires": cert.get("notAfter"),
                    "tls_version": secure_socket.version(),
                }
    except socket.timeout:
        return {"error": "Connection timed out"}
    except ssl.SSLCertVerificationError:
        return {"error": "Certificate verification failed"}
    except ssl.SSLError as error:
        return {"error": f"TLS error: {error}"}
    except OSError as error:
        return {"error": f"Connection error: {error}"}
