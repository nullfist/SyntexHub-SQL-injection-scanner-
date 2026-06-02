"""
Reporting module for generating TXT, JSON, and CSV reports.
"""
import os
import json
import csv
from datetime import datetime
from rich.console import Console

console = Console()

class Reporter:
    def __init__(self, output_dir="reports"):
        self.output_dir = output_dir
        self.findings = []
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)

    def add_finding(self, target_url, endpoint, parameter, payload, vuln_type, risk_level, description):
        """Adds a finding to the internal list."""
        finding = {
            "timestamp": datetime.now().isoformat(),
            "target": target_url,
            "endpoint": endpoint,
            "parameter": parameter,
            "payload": payload,
            "type": vuln_type,
            "risk": risk_level,
            "description": description
        }
        self.findings.append(finding)
        return finding

    def generate_txt(self, filename="report.txt"):
        filepath = os.path.join(self.output_dir, filename)
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write("="*50 + "\n")
            f.write("Syntexchub SQL Injection Scanner Report\n")
            f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("="*50 + "\n\n")
            
            if not self.findings:
                f.write("No vulnerabilities found.\n")
                return filepath

            for i, finding in enumerate(self.findings, 1):
                f.write(f"--- Finding {i} ---\n")
                f.write(f"Target:    {finding['target']}\n")
                f.write(f"Endpoint:  {finding['endpoint']}\n")
                f.write(f"Parameter: {finding['parameter']}\n")
                f.write(f"Payload:   {finding['payload']}\n")
                f.write(f"Type:      {finding['type']}\n")
                f.write(f"Risk:      {finding['risk']}\n")
                f.write(f"Desc:      {finding['description']}\n\n")
        return filepath

    def generate_json(self, filename="report.json"):
        filepath = os.path.join(self.output_dir, filename)
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump({
                "scan_time": datetime.now().isoformat(),
                "total_findings": len(self.findings),
                "findings": self.findings
            }, f, indent=4)
        return filepath

    def generate_csv(self, filename="report.csv"):
        filepath = os.path.join(self.output_dir, filename)
        if not self.findings:
            return filepath
            
        with open(filepath, 'w', encoding='utf-8', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=self.findings[0].keys())
            writer.writeheader()
            writer.writerows(self.findings)
        return filepath

    def generate_all(self, base_filename="scan_report"):
        """Generates reports in all supported formats."""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        base_name = f"{base_filename}_{timestamp}"
        
        txt_path = self.generate_txt(f"{base_name}.txt")
        json_path = self.generate_json(f"{base_name}.json")
        csv_path = self.generate_csv(f"{base_name}.csv")
        
        return txt_path, json_path, csv_path
