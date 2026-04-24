import os
import hashlib
import yara
import clamd
import httpx
import asyncio
import logging
import base64
import re
from config import settings

logger = logging.getLogger(__name__)

# Initialize YARA rules
try:
    yara_rules = yara.compile(filepaths={
        "example": "./rules/example.yar",
        "email":   "./rules/email_scam.yar"
    })
    logger.info("YARA rules compiled successfully.")
except Exception as e:
    logger.error(f"Failed to compile YARA rules: {e}")
    yara_rules = None

# Initialize ClamAV connection
try:
    cd = clamd.ClamdNetworkSocket(settings.clamd_host, settings.clamd_port)
except Exception as e:
    logger.error(f"ClamAV init error: {e}")
    cd = None

# ─────────────────────────────────────────
# Sync helpers (run in thread pool)
# ─────────────────────────────────────────
def _sync_get_file_hash(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for block in iter(lambda: f.read(8192), b""):
            h.update(block)
    return h.hexdigest()

def _sync_clamav_scan(file_path: str):
    with open(file_path, "rb") as fd:
        return cd.instream(fd)

def _sync_yara_scan(file_path: str = None, data: str = None):
    if not yara_rules:
        return []
    if file_path:
        return yara_rules.match(file_path)
    if data:
        return yara_rules.match(data=data.encode("utf-8", errors="ignore"))
    return []

# ─────────────────────────────────────────
# Utility
# ─────────────────────────────────────────
def extract_urls(text: str) -> list:
    pattern = re.compile(r'https?://[^\s<>"\']+|www\.[^\s<>"\']+')
    return pattern.findall(text)

def _vt_configured() -> bool:
    return bool(settings.virustotal_api_key)

# ─────────────────────────────────────────
# Engine: ClamAV
# ─────────────────────────────────────────
async def scan_with_clamav(file_path: str) -> dict:
    result = {"engine": "ClamAV", "status": "error", "details": ""}
    if cd is None:
        result["details"] = "ClamAV daemon not running. Install/start ClamAV."
        return result
    try:
        raw = await asyncio.to_thread(_sync_clamav_scan, file_path)
        val = raw.get("stream", ("ERROR", "Unknown"))
        if val[0] == "OK":
            result["status"] = "safe"
            result["details"] = "No threats detected."
        elif val[0] == "FOUND":
            result["status"] = "malicious"
            result["details"] = val[1]
    except Exception as e:
        result["details"] = f"Connection failed: {str(e)}"
    return result

# ─────────────────────────────────────────
# Engine: YARA
# ─────────────────────────────────────────
async def scan_with_yara(file_path: str = None, text_data: str = None) -> dict:
    result = {"engine": "YARA", "status": "error", "details": []}
    if not yara_rules:
        result["details"] = "YARA rules failed to compile."
        return result
    try:
        matches = await asyncio.to_thread(_sync_yara_scan, file_path, text_data)
        if matches:
            result["status"] = "malicious"
            result["details"] = [m.rule for m in matches]
        else:
            result["status"] = "safe"
            result["details"] = "No threat signatures matched."
    except Exception as e:
        result["details"] = f"YARA error: {str(e)}"
    return result

# ─────────────────────────────────────────
# Engine: VirusTotal
# ─────────────────────────────────────────
async def check_virustotal(target: str, is_url: bool = False) -> dict:
    result = {"engine": "VirusTotal", "status": "skipped", "details": "API key not configured. Get a free key at virustotal.com"}
    if not _vt_configured():
        return result

    headers = {"accept": "application/json", "x-apikey": settings.virustotal_api_key}
    if is_url:
        target_id = base64.urlsafe_b64encode(target.encode()).decode().strip("=")
        url = f"https://www.virustotal.com/api/v3/urls/{target_id}"
    else:
        url = f"https://www.virustotal.com/api/v3/files/{target}"

    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get(url, headers=headers, timeout=12.0)
        if resp.status_code == 200:
            data  = resp.json()
            stats = data["data"]["attributes"]["last_analysis_stats"]
            cats  = data["data"]["attributes"].get("categories", {})
            malicious  = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            result["details"]    = stats
            result["categories"] = cats
            if malicious > 0:
                result["status"] = "malicious"
            elif suspicious > 0:
                result["status"] = "suspicious"
            else:
                result["status"] = "safe"
        elif resp.status_code == 404:
            result["status"]  = "unknown"
            result["details"] = "Not found in VirusTotal database (could be safe or brand new file)."
        else:
            result["status"]  = "error"
            result["details"] = f"API error: HTTP {resp.status_code}"
    except Exception as e:
        result["status"]  = "error"
        result["details"] = f"Network error: {str(e)}"
    return result

# ─────────────────────────────────────────
# Smart Email Analyzer
# ─────────────────────────────────────────
def analyze_email_text(text: str) -> dict:
    """
    Perform heuristic analysis on raw email text / headers.
    Returns a structured analysis report.
    """
    score      = 0
    indicators = []
    text_lower = text.lower()

    # 1. Extract URLs
    urls = extract_urls(text)

    # 2. Urgency keywords
    urgency_words = [
        "urgent", "immediate", "act now", "expires", "suspended",
        "verify", "confirm", "validate", "warning", "alert"
    ]
    found_urgency = [w for w in urgency_words if w in text_lower]
    if found_urgency:
        score += len(found_urgency) * 10
        indicators.append(f"Urgency keywords detected: {', '.join(found_urgency[:5])}")

    # 3. Suspicious links
    suspicious_domains = ["bit.ly", "tinyurl", "t.co", "goo.gl", "cutt.ly", "ow.ly", "is.gd"]
    sus_links = [u for u in urls if any(d in u for d in suspicious_domains)]
    if sus_links:
        score += 30
        indicators.append(f"Shortened/suspicious links found: {', '.join(sus_links[:2])}")

    # 4. Mismatched sender (Reply-To != From)
    from_match   = re.search(r'From:.*?<([^>]+)>', text, re.IGNORECASE)
    replyto_match = re.search(r'Reply-To:.*?<([^>]+)>', text, re.IGNORECASE)
    if from_match and replyto_match:
        if from_match.group(1).strip().lower() != replyto_match.group(1).strip().lower():
            score += 40
            indicators.append(f"From/Reply-To mismatch — possible spoofing")

    # 5. Credential requests
    cred_patterns = ["password", "ssn", "social security", "credit card", "bank account", "pin number"]
    found_creds = [p for p in cred_patterns if p in text_lower]
    if found_creds:
        score += 30
        indicators.append(f"Sensitive data request: {', '.join(found_creds[:3])}")

    # 6. Attachment lure
    att_lures = ["enable macros", "open the attachment", "download the file", "enable content"]
    found_att = [a for a in att_lures if a in text_lower]
    if found_att:
        score += 25
        indicators.append(f"Attachment lure phrase: {', '.join(found_att[:2])}")

    # 7. Crypto keywords
    crypto = ["bitcoin", "btc", "ethereum", "crypto wallet", "transfer funds"]
    found_crypto = [c for c in crypto if c in text_lower]
    if found_crypto:
        score += 35
        indicators.append(f"Crypto-related content: {', '.join(found_crypto[:3])}")

    # Clamp score
    score = min(score, 100)

    if score >= 60:
        threat_level = "malicious"
    elif score >= 30:
        threat_level = "suspicious"
    else:
        threat_level = "safe"

    return {
        "score":       score,
        "threat_level": threat_level,
        "indicators":  indicators,
        "urls_found":  urls,
        "url_count":   len(urls)
    }

# ─────────────────────────────────────────
# Verdict Explanation Generator
# ─────────────────────────────────────────
def generate_explanation(verdict: str, scan_results: dict, mode: str, email_analysis: dict = None) -> str:
    if verdict == "Safe":
        return f"✅ This {mode} appears clean — no malicious signatures, phishing patterns, or known threats were found."

    explanation = []

    yara_res = scan_results.get("yara", {})
    if yara_res.get("status") == "malicious":
        rules = yara_res.get("details", [])
        rule_map = {
            "SocialEngineering_Urgency": "High-urgency social engineering language detected (Phishing).",
            "Credential_Phishing":       "Credential harvesting phrases detected — designed to steal your login.",
            "Crypto_Scam":               "Cryptocurrency scam phrasing detected.",
            "Invoice_Scam":              "Fake invoice / payment scam pattern detected.",
            "Malicious_Attachment":      "Instruction to enable macros or run an attachment — common malware delivery.",
            "ExampleMalwareRule":        "Matches a known malware binary signature.",
        }
        for rule in rules:
            msg = rule_map.get(rule, f"YARA rule matched: {rule}")
            explanation.append(msg)

    clam_res = scan_results.get("clamav", {})
    if clam_res.get("status") == "malicious":
        explanation.append(f"ClamAV identified active malware: {clam_res.get('details')}")

    vt_res = scan_results.get("virustotal", {})
    if vt_res.get("status") in ["malicious", "suspicious"]:
        stats = vt_res.get("details", {})
        count = stats.get("malicious", 0)
        explanation.append(f"Flagged by {count} security vendors on VirusTotal.")
        cats = vt_res.get("categories", {})
        if cats:
            unique_cats = list(set(cats.values()))
            explanation.append(f"Domain classified as: {', '.join(unique_cats[:3])}.")

    if email_analysis and email_analysis.get("indicators"):
        explanation.extend(email_analysis["indicators"])

    if not explanation:
        return f"⚠️ This {mode} was flagged, but specific details are unavailable."
    return " ".join(explanation)

# ─────────────────────────────────────────
# Verdict Aggregation (FIXED LOGIC)
# ─────────────────────────────────────────
def _aggregate_results(clamav_res, yara_res, vt_res, mode: str, target: str, email_analysis: dict = None):
    """
    Smart aggregation:
    - 'skipped' and 'unknown' do NOT count as errors or failures.
    - Only real verdicts (safe/malicious/suspicious) from live engines are weighted.
    - If VT is unconfigured (skipped) and ClamAV failed (error) but YARA says safe → SAFE.
    """
    REAL_VERDICTS = {"malicious", "suspicious", "safe"}

    def status(r): return r.get("status", "skipped")

    active_statuses = [s for s in [status(clamav_res), status(yara_res), status(vt_res)] if s in REAL_VERDICTS]

    if "malicious" in active_statuses:
        final_verdict = "Malicious"
    elif "suspicious" in active_statuses:
        final_verdict = "Suspicious"
    elif active_statuses:
        final_verdict = "Safe"  # at least one engine ran and found nothing
    else:
        final_verdict = "Incomplete"  # no engines were able to run at all

    results = {
        "clamav":     clamav_res,
        "yara":       yara_res,
        "virustotal": vt_res
    }

    return {
        "final_verdict":     final_verdict,
        "target":            target,
        "threat_explanation": generate_explanation(final_verdict, results, mode, email_analysis),
        "email_analysis":    email_analysis,
        "scan_results":      results
    }

# ─────────────────────────────────────────
# Public Scan Runners
# ─────────────────────────────────────────
async def run_full_scan(file_path: str) -> dict:
    file_hash = await asyncio.to_thread(_sync_get_file_hash, file_path)
    clamav_res, yara_res, vt_res = await asyncio.gather(
        scan_with_clamav(file_path),
        scan_with_yara(file_path=file_path),
        check_virustotal(file_hash, is_url=False)
    )
    return _aggregate_results(clamav_res, yara_res, vt_res, mode="file", target=file_hash)

async def run_url_scan(url: str) -> dict:
    # Download live HTML for YARA scan
    async def fetch_html(u: str) -> str:
        try:
            async with httpx.AsyncClient(verify=False) as client:
                r = await client.get(u, timeout=5.0, follow_redirects=True)
                return r.text
        except Exception:
            return ""

    html = await fetch_html(url)
    yara_task = scan_with_yara(text_data=html) if html else asyncio.coroutine(
        lambda: {"engine": "YARA", "status": "error", "details": "Target unreachable"}
    )()

    clamav_res = {"engine": "ClamAV", "status": "skipped", "details": "N/A for remote URLs"}
    yara_res, vt_res = await asyncio.gather(
        scan_with_yara(text_data=html) if html else asyncio.coroutine(lambda: {"engine": "YARA", "status": "skipped", "details": "Could not fetch page"})(),
        check_virustotal(url, is_url=True)
    )
    return _aggregate_results(clamav_res, yara_res, vt_res, mode="URL", target=url)

async def run_hash_scan(file_hash: str) -> dict:
    """Lookup a file hash directly on VirusTotal without uploading anything."""
    clamav_res = {"engine": "ClamAV", "status": "skipped", "details": "N/A for hash lookup"}
    yara_res   = {"engine": "YARA",   "status": "skipped", "details": "N/A for hash lookup"}
    vt_res     = await check_virustotal(file_hash, is_url=False)
    return _aggregate_results(clamav_res, yara_res, vt_res, mode="file hash", target=file_hash)

async def run_text_scan(text: str) -> dict:
    """Scan raw email/text with full heuristic analysis + YARA + VT on embedded URLs."""
    email_analysis = analyze_email_text(text)
    clamav_res = {"engine": "ClamAV", "status": "skipped", "details": "N/A for text input"}

    urls = email_analysis.get("urls_found", [])
    vt_task = check_virustotal(urls[0], is_url=True) if urls else asyncio.coroutine(
        lambda: {"engine": "VirusTotal", "status": "skipped", "details": "No URLs found in email text"}
    )()

    yara_res, vt_res = await asyncio.gather(
        scan_with_yara(text_data=text),
        check_virustotal(urls[0], is_url=True) if urls else asyncio.coroutine(lambda: {"engine": "VirusTotal", "status": "skipped", "details": "No URLs in text"})()
    )

    # Use heuristic threat level as override signal
    email_threat = email_analysis.get("threat_level", "safe")
    if email_threat == "malicious" and yara_res.get("status") != "malicious":
        yara_res["status"]  = "malicious"
        yara_res["details"] = email_analysis.get("indicators", [])

    return _aggregate_results(clamav_res, yara_res, vt_res, mode="email", target="Email Content Block", email_analysis=email_analysis)
