# Syntexchub SQL Injection Scanner

A professional, cybersecurity-focused SQL Injection Detection Framework designed for authorized security testing, educational environments, and vulnerable labs (DVWA, WebGoat, Juice Shop).

## ⚠️ Ethical Usage Warning

**This tool is strictly for authorized security testing and educational purposes.**
Do not run this scanner against any targets without explicit, written permission from the system owner. The authors are not responsible for any misuse or damage caused by this software.

## Features

- **Advanced Detection Engine**: Identifies Error-based, Boolean-based, and Time-based SQL injections.
- **Concurrent Scanning**: Utilizes thread pools for rapid multi-parameter testing.
- **Smart Response Analysis**: Parses HTML structure, status codes, and timing differences.
- **Professional Rate Limiting**: Built-in delays and jitter to prevent accidental DoS.
- **Comprehensive Reporting**: Generates TXT, JSON, and CSV reports automatically.
- **Colorful CLI**: Built with `rich` and `colorama` for a beautiful terminal experience.

## Installation

```bash
git clone https://github.com/Syntexchub/Syntexchub_SQLInjectionScanner.git
cd Syntexchub_SQLInjectionScanner
pip install -r requirements.txt
```

## Usage

Run the scanner against a specific URL with GET parameters:

```bash
python main.py -u "http://127.0.0.1:5000/users?id=1" -t 5
```

### Options

- `-u, --url` : Target URL (Required)
- `-t, --threads` : Number of concurrent threads (Default: 5)
- `-r, --rate` : Rate limit in requests per second (Default: 0 / unlimited)
- `-o, --output` : Output directory for reports (Default: `reports`)
- `--accept-disclaimer` : Bypass the interactive prompt for ethical usage

## Testing the Scanner (Local Lab)

We have included a small, intentionally vulnerable Flask application so you can safely test the scanner.

1. Start the vulnerable app in a separate terminal:
   ```bash
   python tests/vulnerable_app.py
   ```
2. Run the scanner against it:
   ```bash
   python main.py -u "http://127.0.0.1:5000/users?id=1" --accept-disclaimer
   ```

## Architecture

- `main.py`: CLI entry point and argument parsing.
- `scanner/engine.py`: Concurrency and scan orchestration.
- `scanner/analyzer.py`: Response inspection logic (regex, timing, length).
- `scanner/payloads.py`: Safe, non-destructive SQLi payloads categorized by type.
- `scanner/limiter.py`: Traffic shaping and rate limiting.
- `scanner/reporter.py`: Report generation (JSON, CSV, TXT).
