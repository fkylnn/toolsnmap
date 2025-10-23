import nmap
import sys
import json
import requests
from bs4 import BeautifulSoup

def analyze_vulns(script_output):
    """Menganalisis output dari skrip 'vuln' Nmap."""
    vulns = []
    # Output script bisa menjadi string JSON atau format lain
    try:
        data = json.loads(script_output)
        # Logika untuk parsing output JSON dari skrip tertentu
        # Ini mungkin perlu disesuaikan tergantung pada skrip Nmap yang digunakan
    except json.JSONDecodeError:
        # Fallback untuk output non-JSON
        lines = script_output.split('\n')
        for line in lines:
            if 'CVE' in line:
                vulns.append(line.strip())
    return vulns

def get_cve_description(cve_url):
    """
    Mengambil deskripsi CVE dari URL vulners.com.
    """
    try:
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.110 Safari/537.3'}
        response = requests.get(cve_url, headers=headers)
        response.raise_for_status()  # Raise an exception for bad status codes
        soup = BeautifulSoup(response.text, 'html.parser')
        description_tag = soup.find('meta', attrs={'name': 'description'})
        if description_tag and description_tag.get('content'):
            return description_tag.get('content').strip()
        return "Deskripsi tidak ditemukan."
    except requests.RequestException as e:
        return f"Tidak dapat mengambil deskripsi: {e}"

def main():
    """Fungsi utama untuk menjalankan pemindaian Nmap."""
    if len(sys.argv) != 2:
        print("Penggunaan: python nmap_scanner.py <target_ip_atau_host>")
        sys.exit(1)

    target = sys.argv[1]
    print(f"Memulai pemindaian Nmap pada target: {target}")
    print("Argumen Nmap: -sS -sV --script vulners")
    print("Ini mungkin memakan waktu beberapa menit...")

    try:
        nm = nmap.PortScanner()
        # Menjalankan pemindaian dengan deteksi versi layanan dan skrip vulners
        nm.scan(hosts=target, arguments='-sS -sV --script vulners')

        for host in nm.all_hosts():
            print(f"\nHost: {host} ({nm[host].hostname()})")
            print(f"Status: {nm[host].state()}")

            for proto in nm[host].all_protocols():
                print(f"\nProtokol: {proto.upper()}")
                ports = nm[host][proto].keys()
                for port in sorted(ports):
                    state = nm[host][proto][port]['state']
                    if state == 'open':
                        name = nm[host][proto][port]['name']
                        product = nm[host][proto][port].get('product', 'N/A')
                        version = nm[host][proto][port].get('version', 'N/A')
                        
                        print(f"  [+] Port {port}: Terbuka")
                        print(f"      Layanan: {name}")
                        print(f"      Produk: {product}")
                        print(f"      Versi: {version}")

                        # Cek dan tampilkan hasil skrip 'vulners'
                        if 'script' in nm[host][proto][port] and 'vulners' in nm[host][proto][port]['script']:
                            vulners_output = nm[host][proto][port]['script']['vulners']
                            vulns = []
                            for line in vulners_output.split('\n'):
                                line = line.strip()
                                if not line or '\t' not in line:
                                    continue
                                
                                parts = line.split('\t')
                                cve_id = parts[0]
                                score = parts[1]
                                link = parts[2]

                                if 'CVE' in cve_id:
                                    vulns.append({'id': cve_id, 'score': score, 'link': link})
                            
                            if vulns:
                                print("      Kerentanan (CVE) yang terdeteksi (dari Vulners.com):")
                                for vuln in vulns:
                                    print(f"        - {vuln['id']} (Skor: {vuln['score']})")
                                    print(f"          {vuln['link']}")
                                    description = get_cve_description(vuln['link'])
                                    print(f"          Deskripsi: {description}")
                            else:
                                print("      Tidak ada kerentanan CVE yang ditemukan oleh skrip 'vulners'.")
                        else:
                            print("      Tidak ada hasil skrip 'vulners' yang tersedia.")

    except nmap.PortScannerError as e:
        print(f"Error Nmap: {e}")
        print("Pastikan Nmap terinstal dan ada di PATH sistem Anda.")
        sys.exit(1)
    except Exception as e:
        print(f"Terjadi error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()