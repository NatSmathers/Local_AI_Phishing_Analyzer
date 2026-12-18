# 🛡️ Local AI Phishing Triage CLI

A privacy-first, offline Python command-line tool designed to assist Tier-1 Security Operations Center (SOC) analysts with rapid email threat triage.

It combines deterministic Python email header parsing (`SPF`, `DKIM`, `DMARC`), regex extraction for Indicators of Compromise (IOCs), and a locally hosted Large Language Model (`qwen2.5:7b` via Ollama) to generate structured incident triage reports—ensuring sensitive corporate emails never leave your local machine.

---

## 🎯 Why Local AI for Security?
Uploading suspicious corporate emails, internal routing headers, or potential credentials to public cloud AI APIs introduces serious data leakage and compliance risks. By running inference completely offline on local GPU hardware, this pipeline provides automated threat analysis with **zero external data exposure**.

---

## ✨ Key Features
* **Email Header & Authentication Parsing (`email` stdlib):** Extracts `From`, `Return-Path`, `Reply-To`, `Received-SPF`, and `Authentication-Results` (`SPF`, `DKIM`, and `DMARC` statuses) from `.eml` files to detect domain spoofing and authentication failures.
* **Deterministic IOC Extraction (`re`):** Uses regular expressions to extract unique URLs and IPv4 addresses from the email body before passing full context to the LLM.
* **Structured SOC Triage Reports:** Enforces consistent Markdown output covering Verdict/Risk Score, Social Engineering Indicators, Header & Technical IOC Analysis, and Recommended Next Steps.
* **Command-Line Interface (`argparse`):** Analyze any `.eml` or `.txt` file directly from the terminal using the `-e` flag.
* **Collision-Safe Report Saving:** Automatically saves generated Markdown reports to `reports/` without overwriting previous investigations.
* **Defensive Error Handling:** Uses Python's `logging` module to gracefully catch missing files or invalid paths.

---

## 🛠️ Tech Stack
* **Language:** Python 3.x (`argparse`, `email`, `re`, `pathlib`, `logging`)
* **Local LLM Engine:** [Ollama](https://ollama.com)
* **Model:** `qwen2.5:7b`

---

## 📁 Project Structure
```text
local-ai-phishing-triage/
├── samples/                 # Sample phishing and legitimate emails for testing
│   ├── spoofed_invoice.eml  # Simulated phishing .eml with SPF/DKIM/DMARC failures
│   ├── phishing_test.txt    # Plain-text phishing sample
│   └── legit_test.txt       # Benign email sample for false-positive testing
├── reports/                 # Auto-generated Markdown SOC triage reports
├── analyzer.py              # Main CLI application
├── requirements.txt         # Python dependencies
└── README.md
```

---

## 🚀 Getting Started

### 1. Prerequisites
Install [Ollama](https://ollama.com) and pull the `qwen2.5:7b` model:
```bash
ollama pull qwen2.5:7b
```

### 2. Clone & Install Dependencies
```bash
git clone https://github.com/NatSmathers/Local_AI_Phishing_Analyzer.git
cd Local_AI_Phishing_Analyzer
pip install -r requirements.txt
```

### 3. Run an Analysis
Pass the path of any `.eml` or `.txt` email file using the `-e` flag:
```bash
python analyzer.py -e samples/spoofed_invoice.eml
```

---

## 📊 Example Output

```markdown
### 1. Verdict & Risk Level
- **Classification:** Malicious
- **Risk Score:** High
- **Confidence:** High

### 2. Social Engineering Indicators
- **False Urgency & Financial Fear:** Claims an unauthorized \$849.99 auto-debit will process within 3 hours unless the victim signs in immediately to cancel.
- **Authority Impersonation:** Masquerades as "PayPal Billing Support."

### 3. Technical Indicators & Header Analysis
- **Header Spoofing:** Display `From` (`billing@paypal.com`) mismatches both `Return-Path` (`bounce@xn--pypal-4ve.com`, a Punycode homograph domain) and `Reply-To` (`dispute-desk@secure-resolution-center.net`).
- **Email Authentication Failures:** `Authentication-Results` and `Received-SPF` explicitly show `spf=fail`, `dkim=fail`, and `dmarc=fail` for `paypal.com`.
- **Body IOCs:** Unencrypted `http://` credential-harvesting link (`http://secure-resolution-center.net`) and external sender IP `198.51.100.77`.

### 4. Recommended SOC Action
- Quarantine the email across all recipient mailboxes immediately.
- Block the `Return-Path` domain (`xn--pypal-4ve.com`), `Reply-To` domain (`secure-resolution-center.net`), and sending IP (`198.51.100.77`) at the email gateway and firewall.
- Check web proxy logs for any internal traffic to `secure-resolution-center.net` and reset credentials for any affected users.
```

---

## 🔮 Future Roadmap
- [ ] Add HTML tag stripping (`BeautifulSoup`) to isolate visible text from heavily formatted marketing/phishing HTML emails.
- [ ] Integrate a local trusted-domain allowlist to reduce false positives on known internal vendors.
- [ ] Upgrade to a tool-calling agent architecture to perform automated WHOIS and IP reputation lookups.
