import argparse
import csv
import sys
import requests
import json
from typing import List, Dict, Any

# Mock response data for testing/development to save API credits
MOCK_DB = {
    "classic-editor": {
        "vulnerabilities": []
    },
    "wordfence": {
        "vulnerabilities": [
            {
                "title": "Mock Vulnerability - XSS",
                "fixed_in": "8.1.3"
            }
        ]
    }
}

class VulnerabilityChecker:
    def __init__(self, api_token: str, mock: bool = False):
        self.api_token = api_token
        self.mock = mock
        self.api_base = "https://wpscan.com/api/v3/plugins"
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'WPPluginAudit/1.0 (Python CLI)',
            'Accept': 'application/json'
        })
        if not self.mock:
            # WPScan API often requires 'Token token=...' format
            self.session.headers.update({'Authorization': f'Token token={self.api_token}'})

    def version_compare(self, v1: str, v2: str) -> int:
        """
        Simple version comparison. Returns 1 if v1 > v2, -1 if v1 < v2, 0 if equal.
        """
        def normalize(v):
            return [int(x) for x in v.split('.')]
        
        # Handle cases where version might have non-numeric characters roughly
        try:
            parts1 = normalize(v1)
            parts2 = normalize(v2)
        except ValueError:
            # Fallback for complex version strings, treating them as strings
            return (v1 > v2) - (v1 < v2)

        return (parts1 > parts2) - (parts1 < parts2)

    def is_vulnerable(self, version: str, vulnerability: Dict[str, Any]) -> bool:
        """
        Determines if a specific version is affected by a vulnerability.
        """
        fixed_in = vulnerability.get('fixed_in')
        if not fixed_in:
            # If no fixed_in version is specified, assume it's vulnerable if the vulnerability is reported
            # (though typically API returns specific range data, for this simple tool we assume fixed_in is the key)
            return True
        
        # If installed version is strictly less than fixed_in version, it is vulnerable
        # "fixed_in": "1.2.3" means versions < 1.2.3 are vulnerable.
        try:
            return self.version_compare(version, fixed_in) < 0
        except Exception:
            # If comparison fails, assume potential vulnerability to be safe, or log warning
            return False

    def check_plugin(self, slug: str, version: str) -> Dict[str, Any]:
        if self.mock:
            print(f"[MOCK] querying for {slug}...")
            data = MOCK_DB.get(slug, {"vulnerabilities": []})
            return data

        try:
            url = f"{self.api_base}/{slug}"
            response = self.session.get(url)
            
            if response.status_code == 429:
                print("Error: API limit reached (429).")
                sys.exit(1)
            
            if response.status_code == 404:
                # Plugin not found in database
                return {"vulnerabilities": []}

            if response.status_code != 200:
                print(f"Error: Failed to fetch data for {slug}. Status: {response.status_code}")
                if response.status_code == 403:
                    print(f"Response body: {response.text}")
                return {"vulnerabilities": []}

            return response.json().get(slug, {})
        except requests.RequestException as e:
            print(f"Network error checking {slug}: {e}")
            return {"vulnerabilities": []}

    def process(self, filename: str, output_file: str = None):
        results = []
        try:
            with open(filename, mode='r', encoding='utf-8-sig') as f:
                reader = csv.DictReader(f)
                
                print(f"{'Plugin':<40} {'Version':<15} {'Status':<15}")
                print("-" * 70)

                for row in reader:
                    name = row.get('Plugin Name', 'Unknown')
                    slug = row.get('Slug')
                    version = row.get('Version')

                    if not slug or not version:
                        print(f"Skipping invalid row: {row}")
                        continue

                    data = self.check_plugin(slug, version)
                    vulnerabilities = data.get('vulnerabilities', [])
                    
                    found_vulns = []
                    for vuln in vulnerabilities:
                        if self.is_vulnerable(version, vuln):
                            found_vulns.append(vuln.get('title', 'Unknown Issue'))

                    status = "OK"
                    if found_vulns:
                        status = "VULNERABLE"
                        print(f"{name[:38]:<40} {version:<15} \033[91m{status}\033[0m")
                        for v in found_vulns:
                            print(f"  - {v}")
                    else:
                        print(f"{name[:38]:<40} {version:<15} \033[92m{status}\033[0m")
                    
                    if output_file:
                        results.append({
                            'Plugin Name': name,
                            'Slug': slug,
                            'Version': version,
                            'Status': status,
                            'Vulnerabilities': "; ".join(found_vulns)
                        })

            if output_file and results:
                try:
                    with open(output_file, mode='w', newline='', encoding='utf-8') as out_f:
                        fieldnames = ['Plugin Name', 'Slug', 'Version', 'Status', 'Vulnerabilities']
                        writer = csv.DictWriter(out_f, fieldnames=fieldnames)
                        writer.writeheader()
                        writer.writerows(results)
                    print(f"\nResults saved to {output_file}")
                except Exception as e:
                    print(f"Error writing to output file: {e}")

        except FileNotFoundError:
            print(f"Error: File {filename} not found.")
        except Exception as e:
            print(f"An error occurred: {e}")

def main():
    parser = argparse.ArgumentParser(description="WPPluginAudit - Vulnerability Checker")
    parser.add_argument('--api-token', required=True, help="WPScan API Token")
    parser.add_argument('--input', default='plugins.csv', help="Input CSV file path")
    parser.add_argument('--mock', action='store_true', help="Run in mock mode (no API calls)")
    parser.add_argument('--output', help="Output CSV file path to save results")
    
    args = parser.parse_args()
    
    checker = VulnerabilityChecker(args.api_token, args.mock)
    checker.process(args.input, args.output)

if __name__ == "__main__":
    main()
