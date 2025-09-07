from flask import Flask, render_template, request, jsonify
import requests
import dns.resolver
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

# ------------ Konfigurasi ------------
API_KEY = "AIzaSyB_B28EUkGuUOTIgq3AHHyLFQHixh5-yR0"
CX      = "9736f04a8c9684f49"

app = Flask(__name__)

TIMEOUT = 3   # lebih cepat (3 detik)
HEADERS = {"User-Agent": "URLGuardian/1.0"}
MAX_WORKERS = 8
MAX_DOMAINS = 5   # batas maksimal domain sekali cek


# ------------ Utilitas ------------
def normalize_domain(raw_url: str) -> str:
    parsed = urlparse(raw_url.strip())
    if parsed.netloc:
        return parsed.netloc
    return raw_url.strip()


# ------------ Fungsi Cek ------------
def cek_indeks(domain: str) -> str:
    try:
        resp = requests.get(
            "https://www.googleapis.com/customsearch/v1",
            params={"key": API_KEY, "cx": CX, "q": f"site:{domain}"},
            timeout=TIMEOUT,
        ).json()
        return "✔ Indeks" if "items" in resp else "✘ Tidak Indeks"
    except requests.RequestException:
        return "⚠ Error API"


def cek_safebrowsing(domain: str) -> str:
    api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={API_KEY}"
    payload = {
        "client": {"clientId": "urlguardian", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": f"http://{domain}"}],
        },
    }
    try:
        resp = requests.post(api_url, json=payload, timeout=TIMEOUT).json()
        return "🚫 Phishing/Malware" if "matches" in resp else "✔ Aman"
    except requests.RequestException:
        return "⚠ Error API"


def cek_nawala(domain: str) -> str:
    try:
        dns.resolver.resolve(domain, "A")
        return "✔ Aman"
    except dns.resolver.NXDOMAIN:
        return "🚫 Blokir Nawala"
    except Exception:
        return "⚠ Error DNS"


def cek_hosting(domain: str) -> str:
    try:
        r = requests.get(f"http://{domain}", headers=HEADERS, timeout=TIMEOUT)
        if "suspend" in r.text.lower():
            return "🚫 Suspend"
        return "✔ Aktif" if r.status_code < 500 else "⚠ Tidak Bisa Akses"
    except requests.RequestException:
        return "⚠ Tidak Bisa Akses"


def cek_url(domain: str) -> dict:
    return {
        "URL": domain,
        "Google Index": cek_indeks(domain),
        "SafeBrowsing": cek_safebrowsing(domain),
        "Nawala": cek_nawala(domain),
        "Hosting": cek_hosting(domain),
    }


# ------------ Fungsi untuk ThreadPool ------------
def cek_urls_parallel(domains):
    results = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        future_to_domain = {executor.submit(cek_url, d): d for d in domains}
        for future in as_completed(future_to_domain):
            try:
                results.append(future.result())
            except Exception:
                results.append({
                    "URL": future_to_domain[future],
                    "Google Index": "⚠ Error",
                    "SafeBrowsing": "⚠ Error",
                    "Nawala": "⚠ Error",
                    "Hosting": "⚠ Error"
                })
    return results


# ------------ Route Flask ------------
@app.route("/", methods=["GET"])
def home():
    return render_template("index.html", results=[])

@app.route("/cek", methods=["POST"])
def cek_ajax():
    raw = request.json.get("urls", "")
    domains = [normalize_domain(u) for u in raw.splitlines() if u.strip()]
    
    # batasi maksimal domain
    warning = None
    if len(domains) > MAX_DOMAINS:
        domains = domains[:MAX_DOMAINS]
        warning = f"⚠ Maksimal {MAX_DOMAINS} domain sekali cek. Domain lain diabaikan."
    
    results = cek_urls_parallel(domains) if domains else []
    return jsonify({"results": results, "warning": warning})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)
