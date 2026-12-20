"""webaddr.py - the address of the web interface as the user types it.

One pure function, so the display can show the address without asking the
network stack, and a test can check it without a device. The port is the one
webapp.py listens on.
"""

WEB_PORT = 8000


def web_address(ips, port=WEB_PORT):
    """http://<first non-loopback IPv4>:<port>, or localhost when there is none."""
    candidates = sorted(ip for ip in (ips or [])
                        if ip and not str(ip).startswith("127."))
    host = candidates[0] if candidates else "localhost"
    return f"http://{host}:{port}"
