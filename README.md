
<img width="1254" height="562" alt="Screenshot 2026-12-19 183740" src="https://github.com/user-attachments/assets/823b2790-c13a-4ff1-946e-271ffc27e79a" />


# 🔒 Lockfile JSON Scanner

A zero-dependency Python CLI tool that scans `package-lock.json` for potential npm supply-chain attacks.

Detects suspicious dependencies, typosquatted packages, unexpected version changes, modified integrity hashes, malicious install scripts, and suspicious download sources.

## Installation

```bash
git clone https://github.com/binamra-lex/lockfile-json-scanner.git
cd lockfile-json-scanner
pip install -e .
```

Requires Python 3.8+.

## Usage

Run inside your Node.js project:

```bash
lockfile-json-scanner
```

Scan a specific project:

```bash
lockfile-json-scanner ./my-app
```

Run in strict mode with a JSON report:

```bash
lockfile-json-scanner --check --json report.json --strict
```

## How It Works

- Creates a snapshot of your lockfile on the first scan.
- Compares future scans against the saved snapshot.
- Detects suspicious dependency changes.
- Reports findings with severity levels.
- Updates the baseline automatically when no warnings or critical issues are found.

After reviewing findings, accept the current lockfile as the new baseline:

```bash
lockfile-json-scanner --update-baseline
```

## License

MIT
