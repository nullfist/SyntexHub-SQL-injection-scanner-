"""
Syntexchub SQL Injection Scanner
A professional cybersecurity-focused SQLi detection framework.
Designed for authorized security testing and vulnerable labs.
"""
import argparse
import sys
import time
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

from scanner.engine import ScannerEngine

console = Console()

BANNER = """[bold cyan]
  _____             _                 _           _     
 / ____|           | |               | |         | |    
| (___  _   _ _ __ | |_ _____  ______| |__  _   _| |__  
 \___ \| | | | '_ \| __/ _ \ \/ /____| '_ \| | | | '_ \ 
 ____) | |_| | | | | ||  __/>  <     | | | | |_| | |_) |
|_____/ \__, |_| |_|\__\___/_/\_\    |_| |_|\__,_|_.__/ 
         __/ |                                          
        |___/                                           
[/bold cyan]
[bold green]Advanced SQL Injection Detection Framework v1.0[/bold green]
[italic]Strictly for educational use and authorized testing only.[/italic]
"""

DISCLAIMER = """
[bold red]WARNING: ETHICAL USAGE ONLY[/bold red]
This tool is designed to identify vulnerabilities in web applications.
You must have explicit, written permission from the system owner before running this tool against any target.
By continuing, you agree that you are fully responsible for your actions and that the authors assume no liability.
"""

def print_banner():
    console.print(BANNER)
    console.print(Panel.fit(DISCLAIMER, border_style="red"))

def main():
    parser = argparse.ArgumentParser(description="Syntexchub SQL Injection Scanner")
    parser.add_argument('-u', '--url', help='Target URL (e.g., http://localhost/vuln.php?id=1)', required=True)
    parser.add_argument('-t', '--threads', type=int, default=5, help='Number of concurrent threads (default: 5)')
    parser.add_argument('-r', '--rate', type=float, default=0, help='Rate limit in requests per second (default: 0 = unlimited)')
    parser.add_argument('-o', '--output', default='reports', help='Output directory for reports (default: reports)')
    parser.add_argument('--accept-disclaimer', action='store_true', help='Accept the ethical usage disclaimer')
    
    args = parser.parse_args()

    print_banner()
    
    if not args.accept_disclaimer:
        response = console.input("[yellow]Do you agree to the ethical usage terms? (y/N): [/yellow]")
        if response.lower() != 'y':
            console.print("[red]Aborting. You must agree to the ethical usage terms.[/red]")
            sys.exit(1)

    console.print(f"\n[bold blue][*] Starting scan against:[/bold blue] {args.url}")
    console.print(f"[blue][*] Threads:[/blue] {args.threads}")
    console.print(f"[blue][*] Rate Limit:[/blue] {args.rate if args.rate > 0 else 'Unlimited'}")
    console.print("-" * 50)

    start_time = time.time()
    
    engine = ScannerEngine(
        target_url=args.url,
        threads=args.threads,
        rate_limit=args.rate,
        output_dir=args.output
    )
    
    findings = engine.run()
    
    scan_duration = time.time() - start_time
    
    console.print("\n" + "-" * 50)
    console.print(f"[bold green]Scan completed in {scan_duration:.2f} seconds.[/bold green]")
    
    if findings:
        console.print(f"\n[bold red][!] Found {len(findings)} potential vulnerabilities![/bold red]\n")
        
        table = Table(title="Vulnerability Summary")
        table.add_column("Parameter", style="cyan")
        table.add_column("Type", style="magenta")
        table.add_column("Risk", style="red")
        
        for f in findings:
            table.add_row(f['parameter'], f['type'], f['risk'])
            
        console.print(table)
        
        console.print("\n[bold]Generating reports...[/bold]")
        txt, json_rep, csv_rep = engine.reporter.generate_all()
        console.print(f"[green][OK] TXT Report:[/green] {txt}")
        console.print(f"[green][OK] JSON Report:[/green] {json_rep}")
        console.print(f"[green][OK] CSV Report:[/green] {csv_rep}")
    else:
        console.print("\n[bold green][OK] No vulnerabilities found.[/bold green]")

if __name__ == "__main__":
    main()
