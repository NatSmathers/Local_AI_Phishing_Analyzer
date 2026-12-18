from pathlib import Path
from datetime import datetime
from email import policy
from email.parser import BytesParser
import sys
import re
import ollama
import argparse
import logging

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

MODEL = "qwen2.5:7b"

SYSTEM_PROMPT = """
You are an experienced Tier-1 Security Operations Center (SOC) Analyst specializing in email threat triage and phishing investigation.

Your task is to analyze the provided email headers, body text, and pre-extracted Indicators of Compromise (URLs and IP addresses) to generate a concise, objective triage report.

Format your response strictly in Markdown using the following four sections:

### 1. Verdict & Risk Level
- **Classification:** [Safe | Suspicious | Malicious]
- **Risk Score:** [Low | Medium | High | Critical]
- **Confidence:** [Low | Medium | High]

### 2. Social Engineering Indicators
Identify any psychological triggers or manipulation tactics used in the email body (e.g., false urgency, fear of account suspension or unauthorized charges, authority impersonation, generic greetings). If none are present, state "None detected."

### 3. Technical Indicators & Header Analysis
Evaluate the email headers, authentication status, and pre-extracted IOCs. Look specifically for:
- **Header Spoofing:** Mismatches between `From`, `Return-Path`, and `Reply-To` domains, or Punycode/homograph domains.
- **Email Authentication:** Any `fail` or `softfail` statuses in `SPF`, `DKIM`, or `DMARC` within `Authentication-Results` or `Received-SPF` (note if headers are "Not present").
- **Body IOCs:** Suspicious or typosquatted domains, unencrypted `http://` links, and external IP addresses.

### 4. Recommended SOC Action
Provide 2–3 clear, actionable next steps for a junior analyst (e.g., quarantine email, block sender/return-path domains at the email gateway, hunt for recipient clicks in proxy logs, or mark as false positive and release).

Guidelines:
- Base your findings strictly on the evidence provided.
- Keep bullet points direct, technical, and free of conversational filler.
"""


def read_email(email_file):
    file_path = Path("samples") / email_file
    if not file_path.exists():
        print(f"File path error: {email_file} does not exist.")
        return
    with file_path.open("r", encoding="utf-8") as f:
        file_path = f.read()
        return file_path

def parser_eml(file_path):
    if file_path.exists():
        raw_bytes = file_path.read_bytes()
        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
        from_header = msg.get("From", "Not present")
        return_header = msg.get("Return-Path", "Not present")
        reply_header = msg.get("Reply-To", "Not present")
        spf_header = msg.get("Received-SPF", "Not present")
        auth_headers = msg.get_all("Authentication-Results", [])
        plain_headers = msg.get_body(preferencelist=("plain", "html"))
        
        
        auth_results = '\n'.join(auth_headers) if auth_headers else "Not present"
        body_text = plain_headers.get_content() if plain_headers else ""
        
        return {
            "from": from_header,
            "return_path": return_header,
            "reply_to": reply_header,
            "received_spf": spf_header,
            "auth_results": auth_results,
            "body": body_text,
        }
    else:
        logging.error("Missing file; exiting program")
        sys.exit(1)


def extract_iocs(text):
    urls = re.findall(r"https?://[^\s<>\"']+", text)
    ips = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)
    return {"urls": list(set(urls)), "ips": list(set(ips))}

def analyze_with_ai(email_parser: dict, iocs: dict) -> str:
    user_prompt = f"""
    Analyze the following email headers, body, and pre-extracted Indicators of Compromise:

    --- EMAIL HEADERS & AUTHENTICATION ---
    From: {email_parser['from']}
    Return-Path: {email_parser['return_path']}
    Reply-To: {email_parser['reply_to']}
    Received-SPF: {email_parser['received_spf']}
    Authentication-Results:
    {email_parser['auth_results']}
    --- END HEADERS ---

    --- EMAIL BODY ---
    {email_parser['body']}
    --- END EMAIL BODY ---

    --- PRE-EXTRACTED IOCs ---
    URLs: {iocs['urls']}
    IP Addresses: {iocs['ips']}
    """
    
    response = ollama.chat(model=MODEL, messages=[
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt}
    ])
    
    reply = response['message']['content']
    print(f"AI: {reply}")
    return reply
    
def save_report(reply):
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    file_path = Path("reports") / f"phishing_test_report_{stamp}.txt"
    file_path.touch()
    with file_path.open("w", encoding="utf-8") as f:
        file_path = f.write(reply)
        return file_path
    
if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-e", type=Path, help="Email file")
    args = parser.parse_args()
    if args.e:
        email_parser = parser_eml(Path(args.e))
        iocs = extract_iocs(email_parser['body'])
        reply = analyze_with_ai(email_parser, iocs)
        save_report(reply)
    else:
        logging.error("Missing file; exiting program")