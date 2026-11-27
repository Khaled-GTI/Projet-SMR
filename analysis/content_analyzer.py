"""
Content Analyzer Module
Specialized LLM analysis for email content, headers, and context
Focuses on sender verification, social engineering, and phishing detection

Migrated to use:
- analysis/llm_client.py: LLMClient singleton
- analysis/contracts.py: BranchStatus, BranchResult, validate_llm_json()
"""
import logging
import json
import re
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed
from html.parser import HTMLParser
from html import unescape

from database.connection import SessionLocal
from database.models import Email, AnalysisLog


class HTMLTextExtractor(HTMLParser):
    """Extract text content from HTML, ignoring scripts and styles"""

    def __init__(self):
        super().__init__()
        self.text_parts = []
        self._skip_tag = None

    def handle_starttag(self, tag, attrs):
        if tag in ('script', 'style'):
            self._skip_tag = tag

    def handle_endtag(self, tag):
        if tag == self._skip_tag:
            self._skip_tag = None

    def handle_data(self, data):
        if self._skip_tag is None and data.strip():
            self.text_parts.append(data.strip())

    def get_text(self):
        return '\n'.join(self.text_parts)


from analysis.llm_client import LLMClient, LLMError, LLMGenerationError, UntrustedContentDelimiter
from analysis.contracts import BranchStatus, BranchResult, validate_llm_json

logger = logging.getLogger(__name__)


# Fallback families for heuristic analysis when LLM fails
_FALLBACK_FAMILIES = {
    "urgency": (0.25, "Urgent language", "urgency", [
        r"urgent(e|es)?\b", r"urgence\b", r"imm[ée]diatement\b", r"immediately\b",
        r"sous\s+24\s*h\b", r"within\s+24\s+hours\b", r"act\s+now\b", r"asap\b"]),
    "sensitive": (0.50, "Sensitive information requested", "credential harvesting", [
        r"\bmots?\s+de\s+passe\b", r"\bpassword\b", r"\bidentifiants?\b", r"\bcredentials\b",
        r"\bcarte\s+(bancaire|de\s+cr[ée]dit)\b", r"\bcredit\s+card\b", r"\biban\b",
        r"\bcvv\b", r"\bcvc\b", r"\bcode\s+de\s+v[ée]rification\b", r"\bverification\s+code\b",
        r"\bssn\b", r"\bsocial\s+security\b"]),
    "cta": (0.25, "Pressure call to action", "pressure", [
        r"\bcliquez\s+(ici|sur\s+le\s+lien)\b", r"\bclick\s+(here|the\s+link)\b",
        r"\bv[ée]rifiez\s+votre\s+compte\b", r"\bverify\s+your\s+account\b",
        r"\bcompte\s+(suspendu|bloqu[ée]|d[ée]sactiv[ée])\b",
        r"\baccount\s+(suspended|locked|disabled)\b"]),
    "greeting": (0.10, "Generic greeting", None, [
        r"\bcher\s+client(e)?\b", r"\bdear\s+(customer|user|member)\b", r"\bvalued\s+customer\b"]),
}


class ContentAnalyzer:
    """
    Specialized content analyzer using LLM for comprehensive email analysis
    Detects social engineering, sender spoofing, and phishing attempts

    Uses the shared LLMClient singleton for inference.
    """

    # Schema for validating LLM response - simplified for 1.5B model
    JSON_SCHEMA = {
        "threat_level": {
            "type": "string",
            "required": True
        },
        "is_malicious": {
            "type": "boolean",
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
        "social_engineering_tactics": {
            "type": "array",
            "required": False
        },
        "explanation": {
            "type": "string",
            "required": False
        },
        "fallback_used": {
            "type": "boolean",
            "required": False
        }
    }

    def __init__(self, model_path: str = None, temperature: float = 0.2):
        """
        Initialize Content Analyzer

        Args:
            model_path: Kept for compatibility (not used). The shared LLMClient singleton is used instead.
            temperature: LLM temperature (0.0-1.0)
                        Higher = more nuanced analysis for social engineering
        """
        self.temperature = temperature
        self._llm_client = LLMClient()

    def _get_system_prompt(self) -> str:
        """
        Return specialized prompt for content analysis with:
        - Social engineering detection
        - Sender spoofing identification
        - Phishing pattern recognition

        Simplified for Qwen2.5-1.5B-Instruct model.

        Uses 2 contrasting examples to prevent template copying.
        """
        return """
You are an expert email security analyst specialized in phishing detection.

THREAT LEVELS:
- CRITICAL: Confirmed phishing, sender spoofing, known scam
- HIGH: Strong social engineering, urgent requests for sensitive data
- MEDIUM: Suspicious context, unusual request
- LOW: Minor concerns, likely legitimate
- NONE: No threat detected

OUTPUT FORMAT (JSON ONLY - never copy the example values):
{
  "threat_level": "CRITICAL"|"HIGH"|"MEDIUM"|"LOW"|"NONE",
  "is_malicious": true|false,
  "overall_risk_score": 0.0-1.0,
  "key_findings": ["findings based on actual content"],
  "social_engineering_tactics": ["tactics detected"],
  "explanation": "1-2 sentence explanation"
}

EXAMPLE 1 - PHISHING (high threat):
{
  "threat_level": "HIGH",
  "is_malicious": true,
  "overall_risk_score": 0.82,
  "key_findings": ["Urgent language 'immediately'", "Request for password"],
  "social_engineering_tactics": ["urgency", "credential harvesting"],
  "explanation": "Email demands immediate password action, typical phishing tactic."
}

EXAMPLE 2 - LEGITIMATE (low threat):
{
  "threat_level": "NONE",
  "is_malicious": false,
  "overall_risk_score": 0.05,
  "key_findings": ["Personalized greeting", "No sensitive data requested"],
  "social_engineering_tactics": [],
  "explanation": "Email is personalized, lacks urgency, and makes no suspicious requests."
}

IMPORTANT: Analyze the email content below and produce a NEW response. Do NOT copy values from examples.
"""

    def _extract_text_from_html(self, html: str) -> Tuple[Optional[str], bool]:
        """Extract plain text from HTML, ignoring scripts and styles

        Returns:
            Tuple of (extracted_text, was_error)
            - (None, True) if an error occurred during parsing
            - ("", False) if HTML is empty or contains no text content
            - (text, False) if extraction succeeded

        Does NOT return the raw HTML as fallback.
        """
        if not html or not html.strip():
            return ("", False)
        try:
            parser = HTMLTextExtractor()
            parser.feed(html)
            text = parser.get_text()
            return (text, False)
        except Exception:
            # Parsing error - return None with error flag
            return (None, True)

    def _prepare_content_context(self, email: Email, llm_client: 'LLMClient' = None) -> Tuple[str, bool, str, bool, List[str]]:
        """
        Prepare context for content analysis with dynamic token-aware truncation.

        This function:
        1. Builds the email context
        2. Estimates token count
        3. Truncates intelligently if needed to fit within model limits

        Args:
            email: Email object from database
            llm_client: Optional LLMClient for token counting

        Returns:
            Tuple of (context_text, html_was_truncated, html_content_summary, html_extraction_error, truncation_notes)
        """
        truncation_notes = []

        # Check for headers if available - limit to 100 chars for token safety
        headers = ""
        if hasattr(email, 'headers') and email.headers:
            if isinstance(email.headers, dict):
                headers_str = "\n".join(f"{k}: {v}" for k, v in email.headers.items())
            else:
                headers_str = str(email.headers)
            if len(headers_str) > 100:
                headers = headers_str[:100] + "..."
                truncation_notes.append(f"Headers truncated to 100 chars (was {len(headers_str)})")
            else:
                headers = headers_str

        # Build HTML content - aggressive truncation for token safety
        html_text = ""
        html_was_truncated = False
        html_content_summary = "HTML body"
        html_extraction_error = False

        if email.body_html:
            try:
                extracted_text, extraction_error = self._extract_text_from_html(email.body_html)
                if extraction_error:
                    html_extraction_error = True
                    html_text = "HTML extraction failed"
                elif len(extracted_text) > 200:
                    html_was_truncated = True
                    html_text = extracted_text[:200] + "\n... [truncated]"
                    html_content_summary = f"HTML body (truncated, was {len(extracted_text)} chars)"
                    truncation_notes.append(f"HTML truncated to 200 chars (was {len(extracted_text)})")
                else:
                    html_text = extracted_text
                    html_content_summary = "HTML body"
            except Exception:
                html_extraction_error = True
                html_text = "HTML extraction failed"
        else:
            html_text = "No HTML body"

        # Build body text with aggressive truncation
        body_text = ""
        body_was_truncated = False
        if email.body:
            if len(email.body) > 200:
                body_text = email.body[:200] + "..."
                body_was_truncated = True
                truncation_notes.append(f"Body truncated to 200 chars (was {len(email.body)})")
            else:
                body_text = email.body
        else:
            body_text = "N/A"

        # Build subject with truncation
        subject_text = ""
        if email.subject and len(email.subject) > 100:
            subject_text = email.subject[:100] + "..."
            truncation_notes.append(f"Subject truncated to 100 chars (was {len(email.subject)})")
        elif email.subject:
            subject_text = email.subject
        else:
            subject_text = "No subject"

        # Build context - extremely compact format
        # Using minimal separators and single-line format to save tokens
        context = (
            f"SENDER: {email.sender_name or 'N/A'} <{email.sender_email or 'N/A'}> "
            f"| SUBJECT: {subject_text} "
            f"| BODY: {body_text} "
            f"| {html_content_summary}: {html_text}"
        )

        # Log if we have a client for token estimation
        if llm_client:
            approx_tokens = llm_client._count_tokens(context)
            truncation_notes.append(f"Context estimated at ~{approx_tokens} tokens")

        return context, html_was_truncated, html_content_summary, html_extraction_error, truncation_notes

    def _fallback_analysis(self, email: Email) -> Dict[str, Any]:
        """
        Fallback heuristic analysis when LLM fails.
        Produces the same JSON schema as the LLM for consistency.
        """
        text = f"{email.subject or ''} {email.body or ''}"
        if not (email.body or "").strip() and email.body_html:
            try:
                text += " " + (self._extract_text_from_html(email.body_html)[0] or "")
            except Exception:
                pass
        text = text.lower()
        hit, score, findings, tactics = set(), 0.0, [], []
        for name, (w, label, tactic, pats) in _FALLBACK_FAMILIES.items():
            if any(re.search(p, text) for p in pats):
                hit.add(name)
                score += w
                findings.append(label)
                if tactic:
                    tactics.append(tactic)
        score = min(1.0, score)
        malicious = "sensitive" in hit and len(hit) >= 2
        if malicious:
            level = "CRITICAL" if score >= 0.9 else "HIGH"
        else:
            level = "MEDIUM" if score >= 0.5 else "LOW" if score >= 0.25 else "NONE"
        return {
            "threat_level": level,
            "is_malicious": malicious,
            "overall_risk_score": round(score, 2),
            "key_findings": findings[:3] or ["No suspicious signal detected"],
            "social_engineering_tactics": tactics,
            "explanation": "Heuristic fallback: " + (", ".join(findings) or "no suspicious signal"),
            "fallback_used": True
        }

    def _extract_json_from_response(self, response: str, retry_count: int = 0) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Extract JSON from LLM response with fallback parsing strategies.

        Args:
            response: Raw LLM response string
            retry_count: Retry attempt number (0 = first attempt)

        Returns:
            Tuple of (parsed_json, error_message)
            - (None, error_msg) if parsing failed
            - (parsed_dict, None) if parsing succeeded
        """
        if response is None:
            logger.error("LLM response is None - model may have failed to generate output")
            return None, "LLM response is None"

        if not response or not response.strip():
            logger.error("LLM response is empty")
            return None, "LLM response is empty"

        logger.debug(f"Attempting JSON extraction from response (length: {len(response)})")

        # Strategy 1: Try to find balanced JSON object
        try:
            json_match = re.search(r'\{[\s\S]*\}', response)
            if json_match:
                json_str = json_match.group()
                result = json.loads(json_str)
                logger.debug(f"JSON extraction successful: {json_str[:100]}...")
                return result, None
        except json.JSONDecodeError as e:
            logger.debug(f"Strategy 1 failed: {e}")

        # Strategy 2: Try to find JSON with nested structures (handles extra content)
        try:
            # Find the first '{' and the last '}' to get the balanced JSON
            start = response.find('{')
            end = response.rfind('}')
            if start != -1 and end != -1 and end > start:
                json_str = response[start:end+1]
                result = json.loads(json_str)
                logger.debug(f"Strategy 2 JSON extraction successful")
                return result, None
        except json.JSONDecodeError as e:
            logger.debug(f"Strategy 2 failed: {e}")

        # Strategy 3: Try to fix common JSON issues
        try:
            # Remove markdown code blocks
            clean_response = re.sub(r'```(?:json)?\s*', '', response)
            clean_response = re.sub(r'```\s*', '', clean_response)

            # Fix trailing commas before } or ]
            clean_response = re.sub(r',\s*}', '}', clean_response)
            clean_response = re.sub(r',\s*]', ']', clean_response)

            # Try to parse again
            json_match = re.search(r'\{[\s\S]*\}', clean_response)
            if json_match:
                result = json.loads(json_match.group())
                logger.debug(f"Strategy 3 JSON extraction successful (after cleanup)")
                return result, None
        except json.JSONDecodeError as e:
            logger.debug(f"Strategy 3 failed: {e}")

        # Strategy 4: For retry, try to enforce stricter parsing
        if retry_count > 0:
            try:
                # Extract content between delimiters
                start = response.find('{')
                end = response.find('}') + 1
                if start != -1 and end > start:
                    json_str = response[start:end]
                    # Add missing quotes to keys if possible
                    json_str = re.sub(r'([{,])\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*:', r'\1"\2":', json_str)
                    result = json.loads(json_str)
                    return result, None
            except json.JSONDecodeError as e:
                logger.debug(f"Strategy 4 failed: {e}")

        # Safe logging for response preview (after None/empty check above)
        response_preview = response[:200] if response else "empty"
        logger.warning(f"Could not extract valid JSON from response after {retry_count + 1} attempts")
        logger.warning(f"Response preview: {response_preview}...")
        return None, f"Could not parse JSON from LLM response (tried {retry_count + 1} strategies)"

    def analyze_content(self, email: Email, context: Dict[str, Any] = None) -> BranchResult:
        """
        Analyze email content for security threats using LLM

        Args:
            email: Email object from database
            context: Optional context dict (deprecated, kept for compatibility)

        Returns:
            BranchResult with status, confidence, findings, coverage_limits
        """
        # Check for NOT_APPLICABLE: no text content to analyze
        # NOT_APPLICABLE only if NO source (subject, body, or HTML) contains exploitable text
        # Subject alone IS exploitable content (can detect phishing patterns)
        # Body alone IS exploitable content
        # HTML text extraction alone IS exploitable content

        # Normalize text sources
        subject_text = (email.subject or "").strip() if email.subject else ""
        body_text = (email.body or "").strip() if email.body else ""
        html_text_extracted = ""
        html_was_empty = False
        html_extraction_error = False

        if email.body_html and email.body_html.strip():
            # Extract text from HTML - now returns (text, error_flag)
            try:
                extracted_text, extraction_error = self._extract_text_from_html(email.body_html)
                if extraction_error:
                    html_extraction_error = True
                    html_text_extracted = ""
                else:
                    html_text_extracted = extracted_text
            except Exception:
                # Exception during extraction - treat as error
                html_extraction_error = True
                html_text_extracted = ""
        else:
            html_was_empty = True

        html_text_extracted = html_text_extracted.strip()

        # NOT_APPLICABLE only if all three sources are empty/non-exploitable
        has_exploitable_content = bool(subject_text or body_text or html_text_extracted)

        # ERROR case: HTML extraction truly failed, no exploitable subject or body text
        # This is different from NOT_APPLICABLE where HTML is empty or contains no text
        # but was successfully parsed
        if html_extraction_error and not subject_text and not body_text:
            # True extraction error with no fallback sources
            return BranchResult(
                status=BranchStatus.ERROR,
                confidence_in_legitimacy=None,
                findings=["HTML extraction failed - unable to parse content"],
                coverage_limits=["HTML extraction failed - content could not be extracted from HTML body"],
                error="HTML extraction error with no fallback sources"
            )

        if not has_exploitable_content:
            # No exploitable content from any source
            reasons = []
            if not subject_text:
                reasons.append("no subject")
            if not body_text:
                reasons.append("no text body")
            if html_was_empty:
                reasons.append("no HTML body")
            elif html_extraction_error:
                reasons.append("HTML extraction failed")
            else:
                reasons.append("HTML contained no exploitable text")
            return BranchResult(
                status=BranchStatus.NOT_APPLICABLE,
                confidence_in_legitimacy=None,
                findings=[],
                coverage_limits=[f"Email contains no exploitable text content ({', '.join(reasons)})"]
            )

        # Prepare context for LLM with untrusted content delimiters
        # Note: _prepare_content_context now returns 5 values including truncation_notes
        context_result = self._prepare_content_context(email, self._llm_client)
        context_text, html_was_truncated, html_content_summary, html_extraction_error_ctx, truncation_notes = context_result
        wrapped_context = UntrustedContentDelimiter.wrap_email_content(context_text)
        system_prompt = self._get_system_prompt()

        # Prepare prompt for LLM
        prompt = f"""
{system_prompt}

Please analyze the following email content within the delimiters:

{wrapped_context}
"""

        # Fallback analysis as default
        parsed_json = self._fallback_analysis(email)
        parsed_json["fallback_used"] = True

        try:
            # Call LLMClient.generate() with temperature
            # The LLMClient now automatically adjusts max_new_tokens based on prompt length
            # Using max_new_tokens=64 for faster inference on CPU
            # Generation runs without timeout - lets the model complete its response
            response = self._llm_client.generate(
                prompt=prompt,
                temperature=self.temperature,
                max_new_tokens=768  # Augmenté pour permettre une réponse complète
            )

            # Safe logging - handle None/empty response before any slicing
            if response is None:
                logger.debug("LLM response is None")
            elif not response:
                logger.debug("LLM response is empty")
            else:
                logger.debug(f"LLM response: '{response[:200]}...' (length: {len(response)})")

            # Extract JSON from response with retry and fallback
            max_retries = 2
            parsed_json = None
            last_error = None

            for attempt in range(max_retries + 1):
                parsed_json, error_msg = self._extract_json_from_response(response, retry_count=attempt)

                if parsed_json is not None:
                    # JSON extraction succeeded
                    break

                last_error = error_msg

                if attempt < max_retries:
                    # Retry with a stricter prompt
                    logger.info(f"JSON extraction attempt {attempt + 1} failed, retrying with stricter prompt...")
                    strict_prompt = prompt + "\n\nIMPORTANT: Réponds uniquement avec du JSON valide, sans texte supplémentaire."
                    response = self._llm_client.generate(
                        prompt=strict_prompt,
                        temperature=0.1,
                        max_new_tokens=768
                    )
                    # Safe logging - handle None/empty response before any slicing
                    if response is None:
                        logger.debug("Retry LLM response is None")
                    elif not response:
                        logger.debug("Retry LLM response is empty")
                    else:
                        logger.debug(f"Retry LLM response: '{response[:200]}...' (length: {len(response)})")
                    continue

            if parsed_json is None:
                # Fallback to heuristic analysis
                logger.warning(f"All LLM attempts failed, using fallback analysis: {last_error}")
                parsed_json = self._fallback_analysis(email)
                parsed_json["fallback_used"] = True

            # Validate JSON against schema
            try:
                validated = validate_llm_json(json.dumps(parsed_json), self.JSON_SCHEMA)
            except ValueError as ve:
                # Schema validation failed, use fallback
                logger.warning(f"JSON validation failed: {ve}, using fallback analysis")
                validated = self._fallback_analysis(email)
                validated["fallback_used"] = True
            except Exception as e:
                # Unexpected error during validation, use fallback
                logger.warning(f"Unexpected validation error: {e}, using fallback analysis")
                validated = self._fallback_analysis(email)
                validated["fallback_used"] = True

        except Exception as e:
            # Unexpected error during LLM call, use fallback
            logger.warning(f"Unexpected LLM error: {e}, using fallback analysis")
            validated = self._fallback_analysis(email)
            validated["fallback_used"] = True

            # Build findings list - include all threat-related info
            findings = []

            # Add threat level
            threat_level = validated.get("threat_level", "UNKNOWN")
            findings.append(f"Threat level: {threat_level}")

            # Add is_malicious flag
            is_malicious = validated.get("is_malicious", False)
            findings.append(f"Is malicious: {is_malicious}")

            # Add overall risk score
            overall_risk_score = validated.get("overall_risk_score")
            findings.append(f"Overall risk score: {overall_risk_score}")

            # Add key findings from LLM
            key_findings = validated.get("key_findings") or []
            for finding in key_findings:
                findings.append(f"Key finding: {finding}")

            # Add social engineering tactics
            social_tactics = validated.get("social_engineering_tactics") or []
            for tactic in social_tactics:
                findings.append(f"SOCIAL ENGINEERING: {tactic}")

            # Add explanation (critical for T9 to understand the full assessment)
            explanation = validated.get("explanation")
            if explanation:
                findings.append(f"Explanation: {explanation}")

            # Add fallback indicator if used
            fallback_used = validated.get("fallback_used", False)
            if fallback_used:
                findings.append("ANALYSIS_TYPE: Heuristic fallback (LLM failed)")

            # ContentAnalyzer analyzes content, not email legitimacy
            # confidence_in_legitimacy must be None for content analysis results
            # All threat information (threat_level, is_malicious, overall_risk_score)
            # is preserved in findings for T9 consumption

            # Add full JSON result as a JSON-formatted string in findings for T9 consumption
            # This preserves all validated data including nested structures and type corrections
            # CRITICAL: Truncate to avoid context overflow in aggregation (max 500 chars)
            try:
                json_str = json.dumps(validated, sort_keys=True, ensure_ascii=False)
                json_preview = json_str[:500] if len(json_str) > 500 else json_str
                if len(json_str) > 500:
                    findings.append(f"CONTENT_ANALYSIS_JSON (truncated): {json_preview}...")
                else:
                    findings.append(f"CONTENT_ANALYSIS_JSON: {json_str}")
            except Exception:
                # If serialization fails, return ERROR - never return SUCCESS with invalid content
                return BranchResult(
                    status=BranchStatus.ERROR,
                    confidence_in_legitimacy=None,
                    findings=["Failed to serialize analysis JSON"],
                    coverage_limits=[],
                    error="Failed to serialize analysis JSON to string for findings"
                )

            # Build coverage_limits
            coverage_limits = []

            # Add truncation notes if any
            if truncation_notes:
                for note in truncation_notes:
                    coverage_limits.append(note)

            # Check if HTML extraction failed
            if html_extraction_error_ctx:
                coverage_limits.append("HTML extraction failed - content extracted from subject and text body only")

            # Check if HTML was truncated (based on actual text extraction, not raw bytes)
            if html_was_truncated:
                coverage_limits.append(f"HTML content truncated (was {html_content_summary})")

            # Check if headers were available
            if not (hasattr(email, 'headers') and email.headers):
                coverage_limits.append("Email headers not available for analysis")

            # Check if conversation context missing
            if not (hasattr(email, 'conversation_context') and email.conversation_context):
                coverage_limits.append("Conversation history not available")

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

    def save_analysis_log(self, email_id: int, result: BranchResult) -> Optional[AnalysisLog]:
        """Save analysis result to database"""
        # Only save for SUCCESS, ERROR, TIMEOUT, INVALID_OUTPUT
        if result.status == BranchStatus.NOT_APPLICABLE:
            return None

        db = SessionLocal()
        try:
            log = AnalysisLog(
                email_id=email_id,
                analysis_type="CONTENT_ANALYSIS",
                result={
                    "status": result.status.value,
                    "confidence_in_legitimacy": result.confidence_in_legitimacy,
                    "findings": result.findings,
                    "coverage_limits": result.coverage_limits,
                    "error": result.error
                },
                score_contributions={
                    "content_confidence": result.confidence_in_legitimacy,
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


def analyze_content(email: Email, model_path: str = None, temperature: float = 0.2) -> BranchResult:
    """
    Convenience function to analyze email content

    Note: model_path parameter is kept for compatibility but not used.
    The shared LLMClient singleton is used instead.

    Args:
        email: Email object from database
        model_path: Kept for compatibility (not used)
        temperature: LLM temperature (0.0-1.0)

    Returns:
        BranchResult with analysis results
    """
    analyzer = ContentAnalyzer(temperature=temperature)
    result = analyzer.analyze_content(email)
    analyzer.save_analysis_log(email.id, result)
    return result


def analyze_content_parallel(emails: List[Email], model_path: str = None, max_workers: int = 3, temperature: float = 0.2) -> Dict[int, BranchResult]:
    """
    Analyze multiple emails' content in parallel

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
        analyzer = ContentAnalyzer(temperature=temperature)
        result = analyzer.analyze_content(email)
        analyzer.save_analysis_log(email.id, result)
        return (email.id, result)

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_email = {executor.submit(analyze_single, email): email for email in emails}
        for future in as_completed(future_to_email):
            try:
                email_id, result = future.result()
                results[email_id] = result
            except Exception as e:
                logger.error(f"Error analyzing content: {e}")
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
    print("Content Analyzer - Test Module")
    print("=" * 60)

    print("\nNote: This module uses the shared LLMClient singleton.")
    print("No model is loaded until analyze_content() is called.")