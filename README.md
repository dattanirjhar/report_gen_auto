# report_gen_auto

> **Automated IVA Report Generation** — from raw vulnerability data to polished client-ready reports, no copy-paste required.

```
 ██████╗ ███████╗██████╗  ██████╗ ██████╗ ████████╗     ██████╗ ███████╗███╗   ██╗
 ██╔══██╗██╔════╝██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝    ██╔════╝ ██╔════╝████╗  ██║
 ██████╔╝█████╗  ██████╔╝██║   ██║██████╔╝   ██║       ██║  ███╗█████╗  ██╔██╗ ██║
 ██╔══██╗██╔══╝  ██╔═══╝ ██║   ██║██╔══██╗   ██║       ██║   ██║██╔══╝  ██║╚██╗██║
 ██║  ██║███████╗██║      ╚██████╔╝██║  ██║   ██║       ╚██████╔╝███████╗██║ ╚████║
 ╚═╝  ╚═╝╚══════╝╚═╝       ╚═════╝ ╚═╝  ╚═╝   ╚═╝        ╚═════╝ ╚══════╝╚═╝  ╚═══╝
```

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-AGPL_v3-blue?style=flat-square)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)]()
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-blue?style=flat-square)]()

---

## 🧭 What is this?

This repo automates the generation of **Internal Vulnerability Assessment (IVA) reports** — taking structured vulnerability data as input and producing formatted, client-ready `.docx` reports. No more manually copy-pasting CVEs into Word. No more formatting hell.

The toolkit handles:

- 🔍 Vulnerability data ingestion & normalization
- 📊 Diff-ing vulnerability states across scan cycles
- 📝 Single and multi-target report generation
- 📜 Certificate report generation
- 🎲 Sampling for QA / spot-checks

---

## 🗂️ Repo Structure

```
report_gen_auto/
│
├── iva_generator.py          # Core single-target IVA report generator
├── iva_generator_multi.py    # Multi-target batch report generation
├── iva_sampler.py            # Vulnerability sampler for QA / review
├── vuln_diff.py              # Diff tool — compare vuln states across scans
├── gen_cert_rep.py           # Certificate report generator
│
├── report_sample.docx        # Reference template / output sample
├── requirements.txt          # Python dependencies
└── README.md                 # You are here
```

---

## ⚙️ Setup

### Prerequisites

- Python `3.10+`
- `pip`
- A terminal and a pulse

### 1. Clone the repo

```bash
git clone git@github.com:dattanirjhar/report_gen_auto.git
cd report_gen_auto
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

Activate it:

```bash
# Linux / macOS
source venv/bin/activate

# Windows (PowerShell)
.\venv\Scripts\Activate.ps1

# Windows (CMD)
venv\Scripts\activate.bat
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

---

## 🚀 Usage

All scripts expose a CLI interface. Below are the `--help` outputs for each.

---

### `iva_generator.py` — Single-target IVA Report

```
# TODO: paste output of `python iva_generator.py --help` here
```

---

### `iva_generator_multi.py` — Multi-target Batch Reports

```
# TODO: paste output of `python iva_generator_multi.py --help` here
```

---

### `iva_sampler.py` — Vulnerability Sampler

```
# TODO: paste output of `python iva_sampler.py --help` here
```

---

### `vuln_diff.py` — Vulnerability Diff Tool

```
# TODO: paste output of `python vuln_diff.py --help` here
```

---

### `gen_cert_rep.py` — Certificate Report Generator

```
# TODO: paste output of `python gen_cert_rep.py --help` here
```

---

## 🧪 Quick Example

```bash
# Generate a single IVA report
python iva_generator.py --input scan_results.csv --output ./reports/

# Batch generate for multiple targets
python iva_generator_multi.py --input targets/ --output ./reports/

# Diff two scan cycles
python vuln_diff.py --before scan_v1.csv --after scan_v2.csv

# Sample N vulnerabilities for QA
python iva_sampler.py --input scan_results.csv --n 20

# Generate certificate report
python gen_cert_rep.py --input scan_results.csv --client "Acme Corp"
```

> ⚠️ **Note**: The above commands are illustrative. Refer to each script's `--help` for actual flags and required arguments.

---

## 📦 Dependencies

See [`requirements.txt`](requirements.txt) for the full list. Key packages:

| Package | Purpose |
|---|---|
| `python-docx` | `.docx` report templating & generation |
| *(add others)* | *(describe)* |

---

## 🛠️ Contributing

1. Fork the repo
2. Create a feature branch: `git checkout -b feat/your-feature`
3. Commit with intent: `git commit -m "feat: describe what you did"`
4. Push: `git push origin feat/your-feature`
5. Open a PR

---

## 🔒 Security Note

This tool processes vulnerability assessment data which may be sensitive. Do **not** commit actual scan outputs, client data, or credentials. Add them to `.gitignore`.

```bash
# Recommended .gitignore additions
*.csv
*.xlsx
*.json
reports/
client_data/
.env
```

---

## 👤 Author

**Nirjhar Datta** — [@dattanirjhar](https://github.com/dattanirjhar)

---

## 📄 License

This project is licensed under the **GNU Affero General Public License v3.0 (AGPLv3)**.

This means:

- ✅ Free to use, modify, and distribute
- ✅ Modifications must also be open-sourced under AGPLv3
- ✅ If you run this as a **network service** (e.g. wrap it in an API), you must still release your source — the SaaS loophole is closed
- ❌ Cannot be sublicensed under a proprietary license

See [`LICENSE`](LICENSE) for the full text, or read the human-friendly summary at [tldrlegal.com](https://www.tldrlegal.com/license/gnu-affero-general-public-license-v3-agpl-3-0).
