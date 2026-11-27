"""
URL Analyzer Module
Specialized LLM analysis for URLs, domains, and link evaluation
Focuses on phishing detection, redirect analysis, and domain reputation

Migrated to use:
- analysis/llm_client.py: LLMClient singleton
- analysis/contracts.py: BranchStatus, BranchResult, validate_llm_json()
"""
import logging
import json
import re
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List, Tuple
from urllib.parse import urlparse, unquote
from concurrent.futures import ThreadPoolExecutor, as_completed

from database.connection import SessionLocal
from database.models import Email, Url, AnalysisLog

from analysis.llm_client import LLMClient, LLMError, LLMGenerationError, UntrustedContentDelimiter
from analysis.contracts import BranchStatus, BranchResult, validate_llm_json

logger = logging.getLogger(__name__)


class URLAnalyzer:
    """
    Specialized URL analyzer using LLM for comprehensive link evaluation
    Detects phishing, suspicious domains, and malicious URLs

    Uses the shared LLMClient singleton for inference.
    """

    # Schema for validating LLM response
    JSON_SCHEMA = {
        "threat_level": {
            "type": "string",
            "required": True
        },
        "is_malicious": {
            "type": "boolean",
            "required": True
        },
        "urls_analyzed": {
            "type": "array",
            "required": True
        },
        "overall_risk_score": {
            "type": "number",
            "required": True,
            "minimum": 0.0,
            "maximum": 1.0
        },
        "key_findings": {
            "type": "array",
            "required": False
        },
        "redirect_chains": {
            "type": "array",
            "required": False
        },
        "domain_reputation": {
            "type": "string",
            "required": False
        },
        "explanation": {
            "type": "string",
            "required": False
        }
    }

    def __init__(self, model_path: str = None, temperature: float = 0.2):
        """
        Initialize URL Analyzer

        Args:
            model_path: Kept for compatibility (not used). The shared LLMClient singleton is used instead.
            temperature: LLM temperature (0.0-1.0)
                        Lower = more deterministic for security analysis
        """
        self.temperature = temperature
        self._llm_client = LLMClient()

        # Known URL shorteners (common in phishing)
        self.url_shorteners = {
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'is.gd', 'v.gd', 'ow.ly',
            'rb.gy', 'shorturl.at', 'tiny.cc', 'bc.vc', 'owlt.co', 'ow.ly',
            'sn.im', 'su.pr', 'tr.im', 'to.co', 'x.co', 'rb.gy', 'ow.ly',
            'buff.ly', 'ow.ly', 'bit.do', 'j.mp', 'git.io', 'bit.ly', 't.co',
            'lnkd.in', 'db.tt', 't.co', 't.co', 'q.gs', 'po.st', 'ow.ly'
        }

        # Suspicious TLDs often used in phishing
        self.suspicious_tlds = {
            '.xyz', '.top', '.click', '.link', '.work', '.zip', '.info',
            '.ru', '.cn', '.tk', '.ml', '.ga', '.cf', '.gq', '.pw',
            '.cc', '.su', '.by', '.su', '.tk', '.ml', '.ga', '.cf', '.gq'
        }

    def _get_system_prompt(self) -> str:
        """
        Return specialized prompt for URL analysis with:
        - Phishing detection focus
        - Domain reputation evaluation
        - Redirect chain analysis
        - URL shortener detection
        """
        return """
You are an expert email security analyst specialized in URL and domain analysis.
Your task is to analyze URLs in emails for phishing, malware, and suspicious patterns.

ANALYSIS FOCUS (CRITICAL):
==========================
1. DOMAIN EVALUATION
   - Legitimate domains (linkedin.com, gmail.com, microsoft.com, etc.) - SAFE
   - Homograph attacks (using special characters)
   - Typosquatting (amaz0n.com, faceb00k.com, etc.)
   - Newly registered domains
   - Domains with suspicious keywords

2. URL SHORTENER DETECTION
   - Known shorteners (bit.ly, tinyurl.com, t.co, etc.) - FLAG
   - Multiple shorteners in chain - HIGH RISK
   - Shorteners in unexpected contexts - SUSPICIOUS

3. URL STRUCTURE ANALYSIS
   - IP addresses instead of domain names - FLAG
   - Unusual ports (http://example.com:8080/path) - SUSPICIOUS
   - Long URLs with obfuscation - SUSPICIOUS
   - Suspicious path patterns (/login.php, /verify.php, /account.php)
   - Query string obfuscation (?id=123&token=abc)

4. PHISHING INDICATORS
   - Mismatched display text vs actual URL
   - Login/verify pages from unexpected senders
   - Suspicious subdomains (login-amazon.com, support-gmail.com)
   - URLs matching brand names but not official

5. CONTEXTUAL ANALYSIS
   - Does the URL match the email content?
   - Is the URL unexpected for this sender?
   - Does this look like a known phishing pattern?

THREAT LEVEL CLASSIFICATION:
============================
CRITICAL: Known malicious URL, confirmed phishing, malware link
HIGH: URL shortener with suspicious context, typosquatting detected
MEDIUM: Unusual URL structure, suspicious subdomain, new domain
LOW: Standard URL from expected source
NONE: Safe, legitimate URL

OUTPUT FORMAT (STRICT JSON):
============================
{
    "threat_level": "CRITICAL"|"HIGH"|"MEDIUM"|"LOW"|"NONE",
    "is_malicious": true|false,
    "urls_analyzed": [
        {
            "url": "string",
            "hostname": "string",
            "scheme": "string",
            "threat_assessment": "string",
            "concerns": ["list of specific concerns"],
            "trust_factors": ["list of trust factors"],
            "shortener_detected": true|false,
            "suspicious_tld": true|false,
            "ip_address": true|false,
            "recommendation": "SCAN"|"ALLOW"|"BLOCK"|"REVIEW"
        }
    ],
    "overall_risk_score": 0.0,  // Decimal between 0.0 and 1.0
    "key_findings": [
        "Most significant finding",
        "Secondary finding"
    ],
    "redirect_chains": [
        "Any detected redirect chains"
    ],
    "domain_reputation": "KNOWN_GOOD"|"UNKNOWN"|"SUSPICIOUS"|"KNOWN_BAD",
    "explanation": "Concise explanation of the threat assessment"
}

INSTRUCTIONS:
=============
1. Analyze EACH URL individually
2. Extract hostname and check for typosquatting
3. Check if URL shortener is being used
4. Consider the email context and expected URLs
5. Be conservative - when in doubt, flag as suspicious
6. Return ONLY valid JSON matching the exact format above
7. Risk score: 0.0 = no threat, 1.0 = confirmed malicious
8. PHISHING indicators: login pages from unexpected senders, mismatched domains
9. SUSPICIOUS: URL shorteners, IP addresses, unusual ports
"""

    def _prepare_url_context(self, email: Email, urls: List[Dict]) -> str:
        """Prepare context for URL analysis"""
        context = f"""
EMAIL SUBJECT: {email.subject}
SENDER: {email.sender_name} <{email.sender_email}>
RECEIVED: {email.received_at}

URLS TO ANALYZE:
{'=' * 50}
"""
        for i, url_data in enumerate(urls, 1):
            url = url_data.get('url', '')
            parsed = urlparse(url)
            context += f"""
URL #{i}:
  Full URL: {url}
  Hostname: {parsed.hostname or 'N/A'}
  Scheme: {parsed.scheme or 'N/A'}
  Path: {parsed.path or 'N/A'}
  Query: {parsed.query or 'N/A'}
  Extracted at: {url_data.get('created_at', 'N/A')}
"""
        context += "\n" + "=" * 50 + "\n"
        return context

    def _extract_json_from_response(self, response: str) -> Optional[Dict[str, Any]]:
        """Extract JSON from LLM response"""
        try:
            # Try to find JSON in response
            json_match = re.search(r'\{[\s\S]*\}', response)
            if json_match:
                result = json.loads(json_match.group())
                return result
        except json.JSONDecodeError:
            logger.warning("Could not parse JSON from URL analysis response")
        return None

    def analyze_urls(self, email: Email, urls: List[Dict] = None) -> BranchResult:
        """
        Analyze email URLs for security threats using LLM

        Args:
            email: Email object from database
            urls: List of URL dictionaries (optional, fetched if not provided)

        Returns:
            BranchResult with status, confidence, findings, coverage_limits
        """
        # Fetch URLs if not provided
        if urls is None:
            urls = self._get_urls(email.id)

        # Check for NOT_APPLICABLE: no URLs to analyze
        if not urls:
            return BranchResult(
                status=BranchStatus.NOT_APPLICABLE,
                confidence_in_legitimacy=None,
                findings=[],
                coverage_limits=["No URLs found in email"]
            )

        # Prepare context for LLM with untrusted content delimiters
        context = self._prepare_url_context(email, urls)
        wrapped_context = UntrustedContentDelimiter.wrap_url_content(context)
        system_prompt = self._get_system_prompt()

        # Prepare prompt for LLM
        prompt = f"""
{system_prompt}

Please analyze the following URLs within the delimiters:

{wrapped_context}
"""

        try:
            # Call LLMClient.generate() with temperature
            # Generation runs without timeout - lets the model complete its response
            response = self._llm_client.generate(
                prompt=prompt,
                temperature=self.temperature,
                max_new_tokens=1024
            )

            # Extract JSON from response
            raw_json = self._extract_json_from_response(response)

            if raw_json is None:
                return BranchResult(
                    status=BranchStatus.INVALID_OUTPUT,
                    confidence_in_legitimacy=None,
                    findings=["Could not extract valid JSON from LLM response"],
                    coverage_limits=[],
                    error="LLM response did not contain valid JSON"
                )

            # Validate JSON against schema
            validated = validate_llm_json(json.dumps(raw_json), self.JSON_SCHEMA)

            # Build findings list - include all threat-related info
            findings = []
            for url_info in validated.get("urls_analyzed", []):
                url = url_info.get("url", "unknown")
                threat = url_info.get("threat_assessment", "Unknown")
                findings.append(f"{url}: {threat}")

            # Add threat-level specific info to findings (keeps all LLM output)
            threat_level = validated.get("threat_level", "UNKNOWN")
            findings.append(f"Threat level: {threat_level}")

            is_malicious = validated.get("is_malicious", False)
            findings.append(f"Is malicious: {is_malicious}")

            overall_risk_score = validated.get("overall_risk_score")
            findings.append(f"Overall risk score: {overall_risk_score}")

            # URLAnalyzer analyzes URLs, not email legitimacy
            # confidence_in_legitimacy must be None for URL analysis results
            # All threat information (threat_level, is_malicious, overall_risk_score)
            # is preserved in findings for T9 consumption

            # Add redirect chains to findings
            for redirect in validated.get("redirect_chains", []):
                findings.append(f"Redirect chain: {redirect}")

            # Add domain reputation to findings
            domain_reputation = validated.get("domain_reputation", "UNKNOWN")
            findings.append(f"Domain reputation: {domain_reputation}")

            # Build coverage_limits
            coverage_limits = []

            # Check for URLs that may not have been fully analyzed
            has_unanalyzed_urls = False
            for url_data in urls:
                is_downloaded = url_data.get('is_downloaded', False)
                http_status = url_data.get('http_status')
                # Pages not downloaded or with error status weren't fully analyzed
                if not is_downloaded or (http_status and http_status >= 400):
                    has_unanalyzed_urls = True
                    break

            if has_unanalyzed_urls:
                coverage_limits.append("Some URLs not fully analyzed (page download not attempted)")

            # Add suspicious patterns to findings (from LLM output)
            for pattern in validated.get("key_findings", []):
                findings.append(f"Key finding: {pattern}")

            return BranchResult(
                status=BranchStatus.SUCCESS,
                confidence_in_legitimacy=None,
                findings=findings,
                coverage_limits=coverage_limits,
                error=None
            )

        except LLMError as e:
            return BranchResult(
                status=BranchStatus.ERROR,
                confidence_in_legitimacy=None,
                findings=[],
                coverage_limits=[],
                error=str(e)
            )
        except ValueError as e:
            # Schema validation error
            return BranchResult(
                status=BranchStatus.INVALID_OUTPUT,
                confidence_in_legitimacy=None,
                findings=[],
                coverage_limits=[],
                error=f"Invalid LLM output: {str(e)}"
            )
        except Exception as e:
            # Unexpected error
            return BranchResult(
                status=BranchStatus.ERROR,
                confidence_in_legitimacy=None,
                findings=[],
                coverage_limits=[],
                error=f"Unexpected error during analysis: {str(e)}"
            )

    def _get_urls(self, email_id: int) -> List[Dict]:
        """Get URLs from database for an email"""
        db = SessionLocal()
        try:
            urls = db.query(Url).filter_by(email_id=email_id).all()
            result = []
            for url in urls:
                result.append({
                    "url": url.url,
                    "url_hash": url.url_hash,
                    "created_at": url.created_at.isoformat() if url.created_at else "N/A",
                    "title": url.title,
                    "is_downloaded": url.is_downloaded,
                    "http_status": url.http_status,
                    "safe": url.safe,
                    "malicious": url.malicious
                })
            return result
        finally:
            db.close()

    def save_analysis_log(self, email_id: int, result: BranchResult) -> Optional[AnalysisLog]:
        """Save analysis result to database"""
        # Only save for SUCCESS, ERROR, TIMEOUT, INVALID_OUTPUT
        if result.status == BranchStatus.NOT_APPLICABLE:
            return None

        db = SessionLocal()
        try:
            log = AnalysisLog(
                email_id=email_id,
                analysis_type="URL_ANALYSIS",
                result={
                    "status": result.status.value,
                    "confidence_in_legitimacy": result.confidence_in_legitimacy,
                    "findings": result.findings,
                    "coverage_limits": result.coverage_limits,
                    "error": result.error
                },
                score_contributions={
                    "url_confidence": result.confidence_in_legitimacy,
                    "has_error": result.status in (BranchStatus.ERROR, BranchStatus.TIMEOUT, BranchStatus.INVALID_OUTPUT)
                }
            )
            db.add(log)
            db.commit()
            db.refresh(log)
            return log
        finally:
            db.close()

    def close(self):
        """Clean up resources - no-op since we use singleton"""
        pass


def analyze_urls(email: Email, model_path: str = None, temperature: float = 0.2) -> BranchResult:
    """
    Convenience function to analyze URLs

    Note: model_path parameter is kept for compatibility but not used.
    The shared LLMClient singleton is used instead.

    Args:
        email: Email object from database
        model_path: Kept for compatibility (not used)
        temperature: LLM temperature (0.0-1.0)

    Returns:
        BranchResult with analysis results
    """
    analyzer = URLAnalyzer(temperature=temperature)
    result = analyzer.analyze_urls(email)
    analyzer.save_analysis_log(email.id, result)
    return result


def analyze_urls_parallel(emails: List[Email], model_path: str = None, max_workers: int = 3, temperature: float = 0.2) -> Dict[int, BranchResult]:
    """
    Analyze multiple emails' URLs in parallel

    Args:
        emails: List of Email objects
        model_path: Kept for compatibility (not used)
        max_workers: Maximum parallel workers
        temperature: LLM temperature (0.0-1.0)

    Returns:
        Dict mapping email_id to BranchResult
    """
    results = {}

    def analyze_single(email: Email) -> Tuple[int, BranchResult]:
        analyzer = URLAnalyzer(temperature=temperature)
        result = analyzer.analyze_urls(email)
        analyzer.save_analysis_log(email.id, result)
        return (email.id, result)

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_email = {executor.submit(analyze_single, email): email for email in emails}
        for future in as_completed(future_to_email):
            try:
                email_id, result = future.result()
                results[email_id] = result
            except Exception as e:
                logger.error(f"Error analyzing URLs: {e}")
                # Return ERROR result for failed email
                results[email_id] = BranchResult(
                    status=BranchStatus.ERROR,
                    confidence_in_legitimacy=None,
                    findings=[],
                    coverage_limits=[],
                    error=str(e)
                )

    return results


if __name__ == "__main__":
    import sys

    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    print("=" * 60)
    print("URL Analyzer - Test Module")
    print("=" * 60)

    print("\nNote: This module uses the shared LLMClient singleton.")
    print("No model is loaded until analyze_urls() is called.")