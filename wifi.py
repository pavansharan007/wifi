"""WiFi Doctor: finds why you're 'connected, no internet'. Standard library only."""
import platform
import re
import socket
import ssl
import subprocess
import urllib.error
import urllib.request

OS = platform.system()  # "Windows", "Linux" or "Darwin" (macOS)


def run(cmd):
    """Run a system command, return (succeeded, output)."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="ignore", timeout=10)
        return p.returncode == 0, p.stdout
    except (OSError, subprocess.TimeoutExpired):
        return False, ""


def local_ip():
    """IP address used for outgoing traffic. UDP connect sends no packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return None


def gateway():
    """Your router's IP address."""
    if OS == "Windows":
        _, out = run(["route", "print", "-4"])
        m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", out, re.M)
    elif OS == "Darwin":
        _, out = run(["route", "-n", "get", "default"])
        m = re.search(r"gateway:\s*(\S+)", out)
    else:
        _, out = run(["ip", "route", "show", "default"])
        m = re.search(r"default via (\S+)", out)
    return m.group(1) if m else None


def ping(host):
    ok, out = run(["ping", "-n" if OS == "Windows" else "-c", "2", host])
    return ok and "ttl=" in out.lower()


def wifi_info():
    """Windows only: show network name and signal strength."""
    if OS != "Windows":
        return
    _, out = run(["netsh", "wlan", "show", "interfaces"])
    name = re.search(r"^\s*SSID\s*:\s*(.+)$", out, re.M)
    signal = re.search(r"^\s*Signal\s*:\s*(\d+)%", out, re.M)
    if not signal:
        print("[INFO] WiFi signal: couldn't read it")
        return
    strength = int(signal.group(1))
    print(f"[INFO] WiFi: {name.group(1).strip() if name else '?'}, signal {strength}%")
    if strength < 40:
        print("[WARN] Weak signal, move closer to the router")


def internet_by_ip():
    """Reach public servers by IP, so DNS isn't involved."""
    for host in ("1.1.1.1", "8.8.8.8"):
        try:
            with socket.create_connection((host, 443), timeout=4):
                return True
        except OSError:
            pass
    return False


def dns_works():
    for name in ("google.com", "cloudflare.com"):
        try:
            socket.getaddrinfo(name, 443)
            return True
        except OSError:
            pass
    return False


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def web_check():
    """Return 'ok', 'portal' (login page in the way) or 'fail'."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
    try:
        with opener.open("http://connectivitycheck.gstatic.com/generate_204", timeout=6) as r:
            return "ok" if r.status == 204 else "portal"
    except urllib.error.HTTPError as e:
        return "portal" if 300 <= e.code < 400 else "fail"
    except OSError:
        return "fail"


def https_check():
    """Return None if fine, otherwise the error text."""
    try:
        with urllib.request.urlopen("https://www.google.com", timeout=6):
            return None
    except urllib.error.HTTPError:
        return None  # server replied, so the connection works
    except (OSError, ssl.SSLError) as e:
        return str(e)


def report(name, ok, detail=""):
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}")


def verdict(problem, *fixes):
    print(f"\nPROBLEM: {problem}\nTRY THIS:")
    for i, fix in enumerate(fixes, 1):
        print(f"  {i}. {fix}")


def diagnose():
    print("WiFi Doctor running...\n")
    wifi_info()

    ip = local_ip()
    report("IP address", bool(ip) and not ip.startswith("169.254"), ip or "none")
    if not ip or ip.startswith("169.254"):
        return verdict("Your device didn't get a valid IP from the router (DHCP).",
                       "Forget the network and reconnect",
                       "Restart the router",
                       "Windows: ipconfig /release then ipconfig /renew")

    gw = gateway()
    router_ok = bool(gw) and ping(gw)
    report("Router ping", router_ok, gw or "not found")

    net_ok = internet_by_ip()
    web = web_check()
    report("Internet by IP", net_ok)

    if web == "portal":
        report("Web access", False, "redirected")
        return verdict("A login page (captive portal) is blocking you.",
                       "Open http://neverssl.com in a browser and log in")

    if not net_ok and web != "ok":
        if not router_ok:
            return verdict("Can't confirm you can reach the router, and there's no internet.",
                           "Move closer to the router",
                           "Forget the network and reconnect",
                           "Turn off any VPN, then restart the router")
        return verdict("Router is reachable but the internet isn't.",
                       "Check if other devices also fail",
                       "Restart modem and router",
                       "Check your data limit or call your ISP")

    dns_ok = dns_works()
    report("DNS lookup", dns_ok)
    if not dns_ok:
        return verdict("Internet works but website names can't be resolved (DNS).",
                       "Set DNS to 1.1.1.1 or 8.8.8.8",
                       "Windows: ipconfig /flushdns",
                       "Turn off VPN or private DNS")

    error = https_check()
    report("HTTPS website", error is None, error or "")
    if error and "CERTIFICATE" in error.upper():
        return verdict("Secure connections are failing certificate checks.",
                       "Fix your system date and time",
                       "Check antivirus HTTPS scanning or a campus proxy")
    if error and web != "ok" and not urllib.request.getproxies():
        return verdict("Connected and names resolve, but web traffic isn't getting through. "
                       "Possibly an exhausted data pack or an ISP block.",
                       "Check the data balance on the hotspot phone or your plan",
                       "Try another network to compare",
                       "Check firewall or antivirus")
    if error:
        proxies = urllib.request.getproxies()
        return verdict(f"Network is up but websites fail. Proxy settings: {proxies or 'none'}",
                       "Turn off proxy and VPN",
                       "Check firewall or antivirus")

    print("\nAll good: your internet looks fine. If one site fails, it's probably that site.")


if __name__ == "__main__":
    diagnose()
    input("\nPress Enter to exit...")