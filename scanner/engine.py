"""
Core Scanning Engine handling concurrency and requests.
"""
import requests
import time
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
import concurrent.futures
from rich.progress import Progress
from rich.console import Console

from scanner.payloads import get_all_payloads
from scanner.analyzer import Analyzer
from scanner.limiter import RateLimiter
from scanner.reporter import Reporter

console = Console()

class ScannerEngine:
    def __init__(self, target_url, threads=5, rate_limit=0, output_dir="reports"):
        self.target_url = target_url
        self.threads = threads
        self.limiter = RateLimiter(rate_limit)
        self.analyzer = Analyzer()
        self.reporter = Reporter(output_dir)
        self.payloads = get_all_payloads()
        
        # Disable SSL warnings for self-signed certs in labs
        requests.packages.urllib3.disable_warnings() 
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Syntexchub SQL Injection Scanner v1.0 (Ethical AppSec Tool)'
        })

    def _get_base_response(self, url):
        """Fetch the original unaltered URL for baseline comparison."""
        start_time = time.time()
        try:
            resp = self.session.get(url, verify=False, timeout=10)
            elapsed = time.time() - start_time
            return resp, elapsed
        except requests.RequestException:
            return None, 0

    def test_parameter(self, url, param_name, method='GET'):
        """Test a single parameter for all types of SQLi."""
        results = []
        parsed = urlparse(url)
        params = dict(parse_qsl(parsed.query))
        
        original_value = params.get(param_name, "")
        base_resp, base_time = self._get_base_response(url)
        
        if not base_resp:
            return results

        # 1. Error-Based Testing
        for payload in self.payloads['error']:
            self.limiter.wait()
            test_params = params.copy()
            test_params[param_name] = f"{original_value}{payload}"
            
            test_url = parsed._replace(query=urlencode(test_params)).geturl()
            try:
                resp = self.session.get(parsed._replace(query="").geturl(), params=test_params, verify=False, timeout=10)
                db_error = self.analyzer.analyze_error(resp.text)
                if db_error:
                    finding = self.reporter.add_finding(
                        url, parsed.path, param_name, payload, 
                        f"Error-Based ({db_error})", "High", 
                        f"Database error leaked indicating vulnerability."
                    )
                    results.append(finding)
                    break # Stop testing error-based for this param if one is found
            except requests.RequestException:
                pass

        # 2. Boolean-Based Testing
        if len(results) == 0: # Only if error-based didn't already flag it
            for true_payload, false_payload in zip(self.payloads['boolean_true'], self.payloads['boolean_false']):
                self.limiter.wait()
                test_params_true = params.copy()
                test_params_true[param_name] = f"{original_value}{true_payload}"
                url_true = parsed._replace(query=urlencode(test_params_true)).geturl()
                
                self.limiter.wait()
                test_params_false = params.copy()
                test_params_false[param_name] = f"{original_value}{false_payload}"
                url_false = parsed._replace(query=urlencode(test_params_false)).geturl()
                
                try:
                    base_url = parsed._replace(query="").geturl()
                    resp_true = self.session.get(base_url, params=test_params_true, verify=False, timeout=10)
                    resp_false = self.session.get(base_url, params=test_params_false, verify=False, timeout=10)
                    
                    if self.analyzer.analyze_boolean(base_resp, resp_true, resp_false):
                        finding = self.reporter.add_finding(
                            url, parsed.path, param_name, f"{true_payload} / {false_payload}", 
                            "Boolean-Based", "High", 
                            "Significant response difference between True and False payloads."
                        )
                        results.append(finding)
                        break
                except requests.RequestException:
                    pass

        # 3. Time-Based Testing
        if len(results) == 0:
            for payload in self.payloads['time']:
                self.limiter.wait()
                test_params = params.copy()
                test_params[param_name] = f"{original_value}{payload}"
                test_url = parsed._replace(query=urlencode(test_params)).geturl()
                
                try:
                    start_time = time.time()
                    base_url = parsed._replace(query="").geturl()
                    resp = self.session.get(base_url, params=test_params, verify=False, timeout=15)
                    elapsed = time.time() - start_time
                    
                    if self.analyzer.analyze_time(base_time, elapsed):
                        finding = self.reporter.add_finding(
                            url, parsed.path, param_name, payload, 
                            "Time-Based", "High", 
                            f"Response delayed significantly ({elapsed:.2f}s vs {base_time:.2f}s base)."
                        )
                        results.append(finding)
                        break
                except requests.ReadTimeout:
                     # A timeout can also indicate a successful time-based injection if sleep > timeout
                     finding = self.reporter.add_finding(
                        url, parsed.path, param_name, payload, 
                        "Time-Based", "Medium", 
                        "Request timed out, potentially indicating successful time delay."
                     )
                     results.append(finding)
                     break
                except requests.RequestException:
                    pass

        return results

    def run(self):
        parsed = urlparse(self.target_url)
        params = dict(parse_qsl(parsed.query))
        
        if not params:
            console.print("[yellow][!] No GET parameters found in URL. Only GET parameter scanning is supported in this demo.[/yellow]")
            return []

        console.print(f"[cyan][i] Discovered {len(params)} parameters to test: {', '.join(params.keys())}[/i][/cyan]")
        
        all_findings = []
        
        with Progress() as progress:
            task = progress.add_task("[green]Scanning parameters...", total=len(params))
            
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
                # Map futures to parameters
                future_to_param = {executor.submit(self.test_parameter, self.target_url, param): param for param in params}
                
                for future in concurrent.futures.as_completed(future_to_param):
                    param = future_to_param[future]
                    try:
                        results = future.result()
                        if results:
                            for r in results:
                                console.print(f"[bold red][VULNERABILITY FOUND][/bold red] Parameter '{param}' is vulnerable! ({r['type']})")
                        all_findings.extend(results)
                    except Exception as exc:
                        console.print(f"[red]Error testing parameter {param}: {exc}[/red]")
                    finally:
                        progress.advance(task)
                        
        return all_findings
