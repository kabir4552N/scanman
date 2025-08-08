import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin

# List of common admin paths
admin_paths = ['/admin', '/admin/login', '/admin.php', '/admin123']

# XSS test payload
xss_payload = "<script>alert('xss')</script>"

# SQL Injection test payload
sql_payload = "' OR '1'='1"

def scan_headers(url):
    print("\n[+] Checking Security Headers...")
    try:
        r = requests.get(url)
        headers = r.headers

        missing = []
        required = ['Content-Security-Policy', 'X-Frame-Options', 'X-XSS-Protection', 'Strict-Transport-Security', 'X-Content-Type-Options', 'Referrer-Policy']

        for header in required:
            if header not in headers:
                missing.append(header)

        if missing:
            print(f"[-] Missing Headers: {', '.join(missing)}")
        else:
            print("[+] All important headers present.")
    except:
        print("[-] Failed to scan headers.")

def scan_admin_panel(url):
    print("\n[+] Scanning for exposed admin panels...")
    for path in admin_paths:
        full_url = urljoin(url, path)
        r = requests.get(full_url)
        if r.status_code == 200:
            print(f"[!] Potential admin panel found: {full_url}")

def scan_xss(url):
    print("\n[+] Testing for reflected XSS...")
    test_url = url + f"?vuln={xss_payload}"
    r = requests.get(test_url)
    if xss_payload in r.text:
        print(f"[!] XSS vulnerability found at: {test_url}")
    else:
        print("[-] No reflected XSS found.")

def scan_sql_injection(url):
    print("\n[+] Testing for SQL Injection...")
    test_url = url + f"?id={sql_payload}"
    r = requests.get(test_url)
    errors = ["you have an error in your sql syntax", "mysql_fetch", "ORA-01756", "unclosed quotation mark", "quoted string not properly terminated"]
    for err in errors:
        if err.lower() in r.text.lower():
            print(f"[!] SQL Injection vulnerability found at: {test_url}")
            return
    print("[-] No SQLi found.")

def run_scanner(target_url):
    print(f"=== Scanning: {target_url} ===")
    scan_headers(target_url)
    scan_admin_panel(target_url)
    scan_xss(target_url)
    scan_sql_injection(target_url)
    print("\n✅ Scan Complete.")

if __name__ == "__main__":
    target = input("Enter target URL (e.g., https://example.com): ").strip()
    if not target.startswith("http"):
        target = "http://" + target
    run_scanner(target)
