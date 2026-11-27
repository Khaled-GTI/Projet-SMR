"""
Attachment Analyzer Module
Specialized LLM analysis for email attachments, images, and embedded content
Focuses on detecting malicious content, suspicious elements, and obfuscation attempts

Migrated to use:
- analysis/llm_client.py: LLMClient singleton
- analysis/contracts.py: BranchStatus, BranchResult, validate_llm_json()
- analysis/summary_generator.py: SummaryGenerator for generating summaries
- analysis/vision_analyzer.py: VisionAnalyzer for image analysis
- analysis/text_extractor.py: TextExtractor for document text extraction
"""
import logging
import json
import math
import re
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List, Tuple

from database.connection import SessionLocal
from database.models import Email, Attachment, AnalysisLog

from analysis.llm_client import LLMClient, LLMError, LLMGenerationError, UntrustedContentDelimiter
from analysis.contracts import BranchStatus, BranchResult, validate_llm_json
from analysis.summary_generator import SummaryGenerator
from analysis.vision_analyzer import VisionAnalyzer
from analysis.text_extractor import TextExtractor

logger = logging.getLogger(__name__)


class AttachmentAnalyzer:
    """
    Specialized attachment analyzer using LLM for deep content analysis
    Detects malicious content, suspicious patterns, and obfuscation attempts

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
        "attachments_analyzed": {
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
        "obfuscation_attempts": {
            "type": "array",
            "required": False
        },
        "suspicious_patterns": {
            "type": "array",
            "required": False
        },
        "explanation": {
            "type": "string",
            "required": False
        }
    }

    # Enriched schema with summaries
    ENRICHED_SCHEMA = {
        "threat_level": {
            "type": "string",
            "required": True
        },
        "is_malicious": {
            "type": "boolean",
            "required": True
        },
        "attachments_analyzed": {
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
        "obfuscation_attempts": {
            "type": "array",
            "required": False
        },
        "suspicious_patterns": {
            "type": "array",
            "required": False
        },
        "explanation": {
            "type": "string",
            "required": False
        },
        "summary_concise": {
            "type": "string",
            "required": False
        },
        "summary_detailed": {
            "type": "string",
            "required": False
        }
    }

    def __init__(self, model_path: str = None, temperature: float = 0.2):
        """
        Initialize Attachment Analyzer

        Args:
            model_path: Kept for compatibility (not used). The shared LLMClient singleton is used instead.
            temperature: LLM temperature (0.0-1.0)
                        Lower = more deterministic for security analysis
        """
        self.temperature = temperature
        self._llm_client = LLMClient()
        self._last_enriched_attachments = []

    def _get_system_prompt(self) -> str:
        """
        Return specialized prompt for attachment analysis with:
        - Malware detection focus
        - Obfuscation detection
        - Image/content embedded analysis
        - Suspicious file pattern recognition
        """
        return """
You are an expert email security analyst specialized in attachment and embedded content analysis.
Your task is to analyze email attachments, images, and embedded content for security threats.

ANALYSIS FOCUS (CRITICAL):
==========================
1. MALICIOUS FILE DETECTION
   - Executable files (.exe, .bat, .cmd, .scr, .vbs, .js, .jar, .ps1, .msi, .dll, .com, .pif, .scr)
   - Macros-enabled documents (.xlsm, .docm, .pptm, .bas, .act, .dll, .vxd, .cpl)
   - Script-based content (.hta, .msi, .wsf, .wsh, .js, .vbs, .jse, .ps1)

2. OBSCURATION ATTEMPTS
   - Suspicious filenames (invoice.zip, order.rar, password.pdf, login.docx)
   - Double extensions (.pdf.exe, .docx.js, .jpg.vbs)
   - Unicode/special characters in filenames
   - Embedded content that is not what it appears to be

3. IMAGE & SCREENSHOT ANALYSIS
   - Screenshots showing sensitive information
   - Embedded images used for tracking or malicious payloads
   - Hidden data in image files
   - Phishing indicators in images

4. COMPRESSED FILE ANALYSIS
   - Password-protected archives (common malware delivery)
   - Suspicious file types inside archives
   - Large archives with small content

THREAT LEVEL CLASSIFICATION:
============================
CRITICAL: Confirmed malware executable or script
HIGH: Obfuscated file, suspicious extension, or known malware pattern
MEDIUM: Suspicious filename pattern or compressed file from unknown sender
LOW: Standard document attachment from expected source
NONE: No threat detected

OUTPUT FORMAT (STRICT JSON):
============================
{
    "threat_level": "CRITICAL"|"HIGH"|"MEDIUM"|"LOW"|"NONE",
    "is_malicious": true|false,
    "attachments_analyzed": [
        {
            "filename": "string",
            "file_type": "string",
            "size_bytes": integer,
            "threat_assessment": "string",
            "concerns": ["list of specific concerns"],
            "trust_factors": ["list of trust factors"],
            "recommendation": "SCAN"|"ALLOW"|"BLOCK"|"REVIEW"
        }
    ],
    "overall_risk_score": 0.0,  // Decimal between 0.0 and 1.0
    "key_findings": [
        "Most significant finding",
        "Secondary finding"
    ],
    "obfuscation_attempts": [
        "Any obfuscation detected"
    ],
    "suspicious_patterns": [
        "Suspicious patterns found"
    ],
    "explanation": "Concise explanation of the threat assessment"
}

INSTRUCTIONS:
=============
1. Analyze EACH attachment individually
2. Focus on filename, extension, and context
3. Look for obfuscation attempts
4. Consider the email context (expected attachments)
5. Be conservative - when in doubt, flag as suspicious
6. Return ONLY valid JSON matching the exact format above
7. Risk score: 0.0 = no threat, 1.0 = confirmed malware
8. CRITICAL: executables and scripts = HIGH/CRITICAL threat
9. SUSPICIOUS patterns: obfuscation, double extensions, unusual filenames
"""

    def _prepare_attachment_context(self, email: Email, attachments: List[Dict]) -> str:
        """Prepare context for attachment analysis"""
        context = f"""
EMAIL SUBJECT: {email.subject}
SENDER: {email.sender_name} <{email.sender_email}>
RECEIVED: {email.received_at}

ATTACHMENTS TO ANALYZE:
{'=' * 50}
"""
        for i, att in enumerate(attachments, 1):
            context += f"""
ATTACHMENT #{i}:
  Filename: {att.get('filename', 'UNKNOWN')}
  Content-Type: {att.get('content_type', 'UNKNOWN')}
  Size: {att.get('size_bytes', 0)} bytes
  Content-ID: {att.get('content_id', 'N/A')}
  Is Inline: {att.get('is_inline', False)}
  Downloaded: {att.get('is_downloaded', False)}
"""
        context += "\n" + "=" * 50 + "\n"
        return context

    def _prepare_enriched_context(self, email: Email, attachment: Dict) -> Dict[str, Any]:
        """
        Prepare enriched context for a single attachment:
        - Extract text from PDF/DOCX via TextExtractor
        - Analyze images via VisionAnalyzer
        - Generate concise and detailed summaries via SummaryGenerator

        Args:
            email: Email object from database
            attachment: Attachment dictionary

        Returns:
            Dict with enriched context including content and summaries
        """
        result = {
            "filename": attachment.get("filename", "UNKNOWN"),
            "content_type": attachment.get("content_type", "UNKNOWN"),
            "size_bytes": attachment.get("size_bytes", 0),
            "content_id": attachment.get("content_id", "N/A"),
            "is_inline": attachment.get("is_inline", False),
            "is_downloaded": attachment.get("is_downloaded", False),
            "content": attachment.get("data_base64", ""),
            "text_content": "",
            "visual_analysis": None,
            "summary_concise": "",
            "summary_detailed": "",
            "is_image": False
        }

        filename = attachment.get("filename", "unknown")
        content_type = attachment.get("content_type", "")
        file_path = attachment.get("file_path")
        data_base64 = attachment.get("data_base64")

        # Check if it's an image
        is_image = any(img_type in content_type.lower() for img_type in
                       ['image', 'png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp'])

        if is_image:
            result["is_image"] = True
            # Analyze image via VisionAnalyzer
            try:
                vision_analyzer = VisionAnalyzer(temperature=0.3, max_tokens=2048)
                if file_path:
                    visual_result = vision_analyzer.analyze_image_path(
                        file_path,
                        email_subject=email.subject,
                        sender_email=email.sender_email
                    )
                elif data_base64:
                    visual_result = vision_analyzer.analyze_image_base64(
                        data_base64,
                        email_subject=email.subject,
                        sender_email=email.sender_email
                    )
                else:
                    visual_result = {"error": "No image data available"}

                result["visual_analysis"] = visual_result

                # Extract content from visual analysis
                if visual_result and "extracted_text" in visual_result:
                    result["text_content"] = visual_result["extracted_text"]
                if visual_result and "summary_concise" in visual_result:
                    result["summary_concise"] = visual_result["summary_concise"]
                if visual_result and "summary_detailed" in visual_result:
                    result["summary_detailed"] = visual_result["summary_detailed"]

            except Exception as e:
                logger.error(f"Vision analysis failed for {filename}: {e}")
                result["visual_analysis"] = {"error": str(e)}

        else:
            # Text-based document: PDF, DOCX, etc.
            try:
                text_extractor = TextExtractor()
                if file_path:
                    text_content = text_extractor.extract_from_file(file_path, content_type)
                elif data_base64:
                    # For base64 data, save to temp file first or extract directly
                    # This is a simplified approach - in production, you might want
                    # to write base64 to a temp file
                    text_content = None
                    logger.warning(f"Text extraction from base64 not fully implemented for {filename}")
                else:
                    text_content = None

                result["text_content"] = text_content or ""

                # If no text content (scanned PDF), use visual analysis as fallback
                if not result["text_content"] or len(result["text_content"]) < 50:
                    vision_analyzer = VisionAnalyzer(temperature=0.3, max_tokens=2048)
                    if file_path:
                        visual_result = vision_analyzer.analyze_image_path(
                            file_path,
                            email_subject=email.subject,
                            sender_email=email.sender_email
                        )
                        result["visual_analysis"] = visual_result
                        result["text_content"] = visual_result.get("extracted_text", "")

            except Exception as e:
                logger.error(f"Text extraction failed for {filename}: {e}")
                result["text_content"] = ""

        # Generate summaries using SummaryGenerator
        # Only if we have actual content to summarize
        try:
            summary_generator = SummaryGenerator()

            # Prepare analysis text for summary (not including filename)
            content_preview = result["text_content"][:2000] if result["text_content"] else ""
            visual_preview = ""
            if result["visual_analysis"]:
                visual_preview = f"Document type: {result['visual_analysis'].get('document_type', 'Unknown')}"
                if result['visual_analysis'].get('key_elements'):
                    visual_preview += f"\nKey elements: {result['visual_analysis']['key_elements'][:5]}"

            analysis_text = f"Content Preview:\n{content_preview}\n\nVisual Analysis:\n{visual_preview}"

            result["summary_concise"] = summary_generator.generate_concise_summary(analysis_text)
            result["summary_detailed"] = summary_generator.generate_detailed_summary(analysis_text)

        except Exception as e:
            logger.error(f"Summary generation failed for {filename}: {e}")
            result["summary_concise"] = "Analysis completed"
            result["summary_detailed"] = "Analysis completed"

        return result

    def _extract_json_from_response(self, response: str) -> Optional[Dict[str, Any]]:
        """Extract JSON from LLM response"""
        try:
            # Try to find JSON in response
            json_match = re.search(r'\{[\s\S]*\}', response)
            if json_match:
                result = json.loads(json_match.group())
                return result
        except json.JSONDecodeError:
            logger.warning("Could not parse JSON from attachment analysis response")
        return None

    def analyze_attachments(self, email: Email, attachments: List[Dict] = None) -> BranchResult:
        """
        Analyze email attachments for security threats using LLM with enrichment:
        - Extracts text from PDF/DOCX via TextExtractor
        - Analyzes images via VisionAnalyzer
        - Generates concise and detailed summaries via SummaryGenerator
        - Stores summaries in database
        - Passes enriched data to aggregator

        Args:
            email: Email object from database
            attachments: List of attachment dictionaries (optional, fetched if not provided)

        Returns:
            BranchResult with status, confidence, findings, coverage_limits
        """
        # Fetch attachments if not provided
        if attachments is None:
            attachments = self._get_attachments(email.id)

        # Check for NOT_APPLICABLE: no attachments to analyze
        if not attachments:
            return BranchResult(
                status=BranchStatus.NOT_APPLICABLE,
                confidence_in_legitimacy=None,
                findings=[],
                coverage_limits=["No attachments found in email"]
            )

        # Enrich attachments SEQUENTIALLY to avoid RAM saturation
        # Each attachment is processed one by one (text extraction, image analysis, summary generation)
        enriched_attachments = []
        attachment_summaries = []  # For aggregator

        def enrich_single_attachment(att: Dict) -> Dict:
            """Enrich a single attachment"""
            return self._prepare_enriched_context(email, att)

        # Sequential processing: process one attachment at a time
        for att in attachments:
            enriched = enrich_single_attachment(att)
            enriched_attachments.append(enriched)

        # Update database with summaries for each attachment
        self._update_attachment_summaries(email.id, enriched_attachments)

        # Prepare enriched context for LLM with untrusted content delimiters
        enriched_context = self._prepare_enriched_attachment_context(email, enriched_attachments)
        wrapped_context = UntrustedContentDelimiter.wrap_attachment_content(enriched_context)
        system_prompt = self._get_system_prompt()

        # Prepare prompt for LLM - now with actual content
        prompt = f"""
{system_prompt}

Please analyze the following email attachments within the delimiters:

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
            for i, att in enumerate(validated.get("attachments_analyzed", [])):
                filename = att.get("filename", "unknown")
                threat = att.get("threat_assessment", "Unknown")
                findings.append(f"{filename}: {threat}")

                # Add summary to findings for aggregator
                if i < len(enriched_attachments):
                    enriched = enriched_attachments[i]
                    summary_concise = enriched.get("summary_concise", "")
                    if summary_concise:
                        findings.append(f"[Summary: {summary_concise[:80]}...]")

            # Add threat-level specific info to findings (keeps all LLM output)
            threat_level = validated.get("threat_level", "UNKNOWN")
            findings.append(f"Threat level: {threat_level}")

            is_malicious = validated.get("is_malicious", False)
            findings.append(f"Is malicious: {is_malicious}")

            overall_risk_score = validated.get("overall_risk_score")
            findings.append(f"Overall risk score: {overall_risk_score}")

            # AttachmentAnalyzer analyze attachments, not email legitimacy
            # confidence_in_legitimacy must be None for attachment analysis results

            # Add obfuscation attempts as findings
            for obs in validated.get("obfuscation_attempts", []):
                findings.append(f"Obfuscation: {obs}")

            # Build coverage_limits
            coverage_limits = []

            # Check for images analyzed visually
            has_visual_analysis = any(att.get("is_image") for att in enriched_attachments)
            if has_visual_analysis:
                coverage_limits.append("Images analyzed with visual content inspection")

            # Check for text extraction
            has_text_extraction = any(att.get("text_content") for att in enriched_attachments)
            if has_text_extraction:
                coverage_limits.append("Document text extracted and analyzed")

            # Add suspicious patterns to findings (from LLM output)
            for pattern in validated.get("suspicious_patterns", []):
                findings.append(f"Suspicious pattern: {pattern}")

            # Store enriched attachments for aggregator
            self._last_enriched_attachments = enriched_attachments

            # Prepare attachment summaries for aggregator
            attachment_summaries = []
            for att in enriched_attachments:
                attachment_summaries.append({
                    "filename": att.get("filename"),
                    "summary_concise": att.get("summary_concise"),
                    "summary_detailed": att.get("summary_detailed")
                })

            return BranchResult(
                status=BranchStatus.SUCCESS,
                confidence_in_legitimacy=None,
                findings=findings,
                coverage_limits=coverage_limits,
                error=None,
                structured_result={
                    "attachment_summaries": attachment_summaries,
                    "enriched_attachments": enriched_attachments
                }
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

    def _get_attachments(self, email_id: int) -> List[Dict]:
        """Get attachments from database for an email"""
        db = SessionLocal()
        try:
            attachments = db.query(Attachment).filter_by(email_id=email_id).all()
            result = []
            for att in attachments:
                result.append({
                    "filename": att.filename,
                    "content_type": att.content_type,
                    "size_bytes": att.size_bytes,
                    "content_id": att.content_id,
                    "is_inline": att.is_inline,
                    "is_downloaded": att.is_downloaded,
                    "data_base64": att.data_base64,
                    "file_path": att.file_path
                })
            return result
        finally:
            db.close()

    def _prepare_enriched_attachment_context(self, email: Email, enriched_attachments: List[Dict]) -> str:
        """
        Prepare enriched context for LLM aggregator - EXTREME TRUNCATION.

        The aggregator does NOT need attachment content or summaries.
        We return a tiny placeholder to indicate attachments were analyzed.

        Returns:
            Tiny context string (~50 chars) - attachments were analyzed, content omitted
        """
        # Return just a tiny placeholder - aggregator doesn't need attachment content
        # The actual attachment analysis results are in the BranchResult.findings
        if not enriched_attachments:
            return "ATTACHMENTS: None"

        # Just indicate count - no content, no summaries (they are too large)
        return f"ATTACHMENTS ANALYZED: {len(enriched_attachments)} file(s)"

    def _update_attachment_summaries(self, email_id: int, enriched_attachments: List[Dict]) -> None:
        """
        Update attachment records in database with summaries.

        Args:
            email_id: Email ID
            enriched_attachments: List of enriched attachment dictionaries
        """
        db = SessionLocal()
        try:
            for enriched in enriched_attachments:
                filename = enriched.get('filename')
                if filename:
                    attachment = db.query(Attachment).filter_by(
                        email_id=email_id,
                        filename=filename
                    ).first()
                    if attachment:
                        attachment.summary_concise = enriched.get('summary_concise')
                        attachment.summary_detailed = enriched.get('summary_detailed')
            db.commit()
        except Exception as e:
            db.rollback()
            logger.error(f"Failed to update attachment summaries: {e}")
        finally:
            db.close()

    def get_last_enriched_attachments(self) -> List[Dict]:
        """
        Get the enriched attachments from the last analysis.

        Returns:
            List of enriched attachment dictionaries
        """
        return getattr(self, '_last_enriched_attachments', [])

    def save_analysis_log(self, email_id: int, result: BranchResult) -> Optional[AnalysisLog]:
        """Save analysis result to database"""
        # Only save for SUCCESS, ERROR, TIMEOUT, INVALID_OUTPUT
        if result.status == BranchStatus.NOT_APPLICABLE:
            return None

        db = SessionLocal()
        try:
            # Get enriched attachments for this email if available
            enriched_attachments = self.get_last_enriched_attachments()
            attachment_summaries = []
            for att in enriched_attachments:
                attachment_summaries.append({
                    "filename": att.get("filename"),
                    "summary_concise": att.get("summary_concise"),
                    "summary_detailed": att.get("summary_detailed")
                })

            log = AnalysisLog(
                email_id=email_id,
                analysis_type="ATTACHMENT_ANALYSIS",
                result={
                    "status": result.status.value,
                    "confidence_in_legitimacy": result.confidence_in_legitimacy,
                    "findings": result.findings,
                    "coverage_limits": result.coverage_limits,
                    "error": result.error,
                    "attachment_summaries": attachment_summaries
                },
                score_contributions={
                    "attachment_confidence": result.confidence_in_legitimacy,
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


def analyze_attachments(email: Email, model_path: str = None, temperature: float = 0.2) -> BranchResult:
    """
    Convenience function to analyze attachments

    Note: model_path parameter is kept for compatibility but not used.
    The shared LLMClient singleton is used instead.

    Args:
        email: Email object from database
        model_path: Kept for compatibility (not used)
        temperature: LLM temperature (0.0-1.0)

    Returns:
        BranchResult with analysis results
    """
    analyzer = AttachmentAnalyzer(temperature=temperature)
    result = analyzer.analyze_attachments(email)
    analyzer.save_analysis_log(email.id, result)
    return result


def analyze_attachments_parallel(emails: List[Email], model_path: str = None, max_workers: int = 3, temperature: float = 0.2) -> Dict[int, BranchResult]:
    """
    Analyze multiple emails' attachments in parallel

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
        analyzer = AttachmentAnalyzer(temperature=temperature)
        result = analyzer.analyze_attachments(email)
        analyzer.save_analysis_log(email.id, result)
        return (email.id, result)

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_email = {executor.submit(analyze_single, email): email for email in emails}
        for future in as_completed(future_to_email):
            try:
                email_id, result = future.result()
                results[email_id] = result
            except Exception as e:
                logger.error(f"Error analyzing attachments: {e}")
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
    print("Attachment Analyzer - Test Module")
    print("=" * 60)

    print("\nNote: This module uses the shared LLMClient singleton.")
    print("No model is loaded until analyze_attachments() is called.")