"""
LLM Aggregator Module
Aggregates results from three specialized analyzers (attachment, url, content)
and produces a correlation analysis with legitimacy confidence.
"""
import logging
import json
import re
from typing import Dict, Any, Optional, List

from analysis.contracts import BranchResult, BranchStatus, validate_llm_json
from analysis.llm_client import LLMClient, UntrustedContentDelimiter

logger = logging.getLogger(__name__)


class LLMAggregator:
    """
    LLM-based aggregator that combines three specialized analyses:
    1. Attachment Analysis
    2. URL Analysis
    3. Content Analysis

    Performs correlation and produces a legitimacy confidence score.

    CRITICAL: This class does NOT make final decisions.
    The decide() function in scoring/decision_engine.py is the sole source of decisions.

    BRANCH STATUS HANDLING:
    - SUCCESS: Analysis completed successfully, findings available
    - NOT_APPLICABLE: No data to analyze (e.g., no attachments), not an error
    - ERROR/TIMEOUT/INVALID_OUTPUT: Degraded state, confidence=None required

    OUTPUT CONTRACT:
    - If degraded=True (any branch ERROR/TIMEOUT/INVALID_OUTPUT): confidence_in_legitimacy=None
    - If degraded=False: LLM estimates legitimacy confidence in [0.0, 1.0]
    - Never computes or returns a decision (that's decide()'s role)
    """

    # Schema for LLM aggregation output
    JSON_SCHEMA = {
        "confidence_in_legitimacy": {
            "type": "number",
            "minimum": 0.0,
            "maximum": 1.0,
            "required": False  # Optional: can be None if data insufficient
        },
        "analysis_correlation": {
            "type": "object",
            "required": False
        },
        "summary_of_analyses": {
            "type": "object",
            "required": False
        },
        "key_indicators": {
            "type": "object",
            "required": False
        },
        "justification": {
            "type": "string",
            "required": False
        },
        "recommendations": {
            "type": "array",
            "items": {"type": "string"},
            "required": False
        }
    }

    def __init__(self, temperature: float = 0.1):
        """
        Initialize LLM Aggregator.

        Args:
            temperature: LLM temperature (0.0-1.0). Low for deterministic aggregation.
        """
        self.temperature = temperature
        self._llm_client = LLMClient()

    def _get_system_prompt(self) -> str:
        """Return system prompt for aggregation analysis - EXTREME TRUNCATION."""
        return """EMAIL ANALYZER - CORRELATE THREE ANALYSES.
1. ATTACHMENT: File/security analysis
2. URL: Link/domain analysis
3. CONTENT: Sender/phishing analysis

TASK:
1. Correlate - find consistency/contradictions
2. Score LEGITIMACY 0.0-1.0 (0=malicious, 1=legitimate)
3. Return ONLY valid JSON:

{confidence_in_legitimacy:0.0-1.0|null,
 analysis_correlation:{consistency:"HIGH|MEDIUM|LOW|CONTRADICTORY",overall_assessment:"string",discrepancies_found:[]},
 summary_of_analyses:{attachment:"brief",url:"brief",content:"brief"},
 key_indicators:{positive_indicators:[],negative_indicators:[]},
 justification:"brief explanation",
 recommendations:[]}

RULES:
- If any branch ERROR/TIMEOUT/INVALID_OUTPUT: confidence=null
- Be conservative - low confidence when in doubt
- No extra text - pure JSON only
"""

    def _prepare_aggregation_context(
        self,
        attachment_result: BranchResult,
        url_result: BranchResult,
        content_result: BranchResult
    ) -> str:
        """Prepare context for aggregation analysis from BranchResults."""
        context_lines = [
            "AGGREGATION ANALYSIS INPUT:",
            "=" * 60,
            "This email has been analyzed by three specialized modules.",
            "Your task is to correlate these analyses and assess legitimacy confidence.",
            "",
            "BRANCH STATUS LEGEND:",
            "  SUCCESS = Analysis completed successfully",
            "  NOT_APPLICABLE = No data to analyze (not an error)",
            "  ERROR = Analysis failed with error",
            "  TIMEOUT = Analysis timed out",
            "  INVALID_OUTPUT = Analysis returned invalid JSON",
            ""
        ]

        # Format attachment analysis (NO summaries to save tokens)
        context_lines.extend([
            "1. ATTACHMENT ANALYSIS",
            "=" * 50
        ])
        self._format_branch_result(context_lines, attachment_result, "Attachment")

        # Format URL analysis
        context_lines.extend([
            "",
            "2. URL ANALYSIS",
            "=" * 50
        ])
        self._format_branch_result(context_lines, url_result, "URL")

        # Format content analysis
        context_lines.extend([
            "",
            "3. CONTENT ANALYSIS",
            "=" * 50
        ])
        self._format_branch_result(context_lines, content_result, "Content")

        context_lines.extend([
            "",
            "=" * 60,
            "Based on these three analyses, determine:",
            "1. Overall legitimacy confidence in [0.0, 1.0] (or null if degraded)",
            "2. Consistency between analyses",
            "3. Key indicators supporting or undermining legitimacy",
            "4. Recommendations for handling this email",
            ""
        ])

        return "\n".join(context_lines)

    def _extract_attachment_summaries(self, attachment_result: BranchResult) -> List[Dict]:
        """
        Extract attachment summaries from BranchResult.

        Looks for enriched analysis data including:
        - attachment_summaries in result dict (from save_analysis_log)
        - Summary findings in the findings list

        Args:
            attachment_result: BranchResult from AttachmentAnalyzer

        Returns:
            List of attachment summary dicts with filename, summary_concise, summary_detailed
        """
        summaries = []

        # Try to get from structured result (if passed through)
        if attachment_result.status == BranchStatus.SUCCESS:
            # Check for attachment_summaries in result dict
            if hasattr(attachment_result, 'structured_result') and attachment_result.structured_result:
                summaries = attachment_result.structured_result.get('attachment_summaries', [])

            # Check for summary findings (format: "[Summary: ...]")
            for finding in attachment_result.findings:
                if finding.startswith("[Summary:"):
                    # Extract summary from findings
                    summaries.append({
                        "filename": "Unknown",
                        "summary_concise": finding,
                        "summary_detailed": ""
                    })

        return summaries

    def _all_not_applicable(
        self,
        attachment_result: BranchResult,
        url_result: BranchResult,
        content_result: BranchResult
    ) -> bool:
        """Check if all three branches are NOT_APPLICABLE."""
        return (
            attachment_result.status == BranchStatus.NOT_APPLICABLE and
            url_result.status == BranchStatus.NOT_APPLICABLE and
            content_result.status == BranchStatus.NOT_APPLICABLE
        )

    def _format_branch_result(self, lines: List[str], result: BranchResult, label: str):
        """Format a BranchResult for inclusion in aggregation context.

        EXTREME TRUNCATION: Each branch result must fit in ~150 chars max.
        The LLM only needs the bottom line, not details.

        Format: LABEL: STATUS | FINDINGS_COUNT | KEY_SUMMARY
        """
        # KEY: Limit entire branch output to ~100-150 chars
        lines.append(f"{label.upper()}: {result.status.value}")

        if result.status == BranchStatus.SUCCESS:
            # Count findings, don't show content (content is huge in enriched attachments)
            finding_count = len(result.findings)
            coverage_count = len(result.coverage_limits)
            lines.append(f"[{finding_count} findings, {coverage_count} limits]")
        elif result.status == BranchStatus.NOT_APPLICABLE:
            lines.append("[No data to analyze]")
        elif result.status in (BranchStatus.ERROR, BranchStatus.TIMEOUT, BranchStatus.INVALID_OUTPUT):
            # Truncate error to 50 chars
            error_msg = result.error or 'Unknown error'
            if len(error_msg) > 50:
                error_msg = error_msg[:50] + "..."
            lines.append(f"[ERROR: {error_msg}]")
        else:
            lines.append("[Unknown status]")

    def aggregate_analyses(
        self,
        attachment_result: BranchResult,
        url_result: BranchResult,
        content_result: BranchResult
    ) -> Dict[str, Any]:
        """
        Aggregate three BranchResult analyses and produce legitimacy confidence.

        Args:
            attachment_result: BranchResult from AttachmentAnalyzer
            url_result: BranchResult from URLAnalyzer
            content_result: BranchResult from ContentAnalyzer

        Returns:
            Dictionary with:
            - success: bool (whether aggregation succeeded)
            - degraded: bool (True if any branch failed)
            - confidence_in_legitimacy: Optional[float] (None if degraded)
            - findings: List[str] (all findings from all branches)
            - coverage_limits: List[str] (all coverage limits)
            - structured_result: Dict (LLM output)
            - error: Optional[str] (if aggregation failed)
        """
        # Check for degraded states
        degraded = any(
            result.status in (BranchStatus.ERROR, BranchStatus.TIMEOUT, BranchStatus.INVALID_OUTPUT)
            for result in [attachment_result, url_result, content_result]
        )

        # Collect all findings and coverage limits
        all_findings = []
        all_coverage_limits = []

        for result in [attachment_result, url_result, content_result]:
            all_findings.extend(result.findings)
            all_coverage_limits.extend(result.coverage_limits)

        # Collect branch errors separately (not in findings)
        branch_errors = [
            {"branch": r.status.value, "error": r.error}
            for r in [attachment_result, url_result, content_result]
            if r.error is not None
        ]

        # Check if all branches are NOT_APPLICABLE (no data to aggregate)
        all_not_applicable = self._all_not_applicable(
            attachment_result, url_result, content_result
        )

        # If degraded, return immediately without LLM call
        if degraded:
            return {
                "success": True,
                "degraded": True,
                "confidence_in_legitimacy": None,
                "findings": all_findings,
                "coverage_limits": all_coverage_limits,
                "branch_errors": branch_errors,
                "structured_result": {
                    "summary": "Aggregation completed but some branches failed",
                    "failed_branches": [
                        r.status.value
                        for r in [attachment_result, url_result, content_result]
                        if r.status in (BranchStatus.ERROR, BranchStatus.TIMEOUT, BranchStatus.INVALID_OUTPUT)
                    ]
                },
                "error": None
            }

        # If all branches are NOT_APPLICABLE, return immediately without LLM call
        if all_not_applicable:
            return {
                "success": True,
                "degraded": False,
                "confidence_in_legitimacy": None,
                "findings": all_findings,
                "coverage_limits": all_coverage_limits,
                "branch_errors": branch_errors,
                "structured_result": {
                    "summary": "All branches returned NOT_APPLICABLE - no data to aggregate",
                    "failed_branches": []
                },
                "error": None
            }

        # Build context for LLM
        context = self._prepare_aggregation_context(
            attachment_result, url_result, content_result
        )

        # Prepare prompt for LLM with untrusted content delimiters
        wrapped_context = UntrustedContentDelimiter.wrap_email_content(context)
        system_prompt = self._get_system_prompt()

        prompt = f"""
{system_prompt}

Please aggregate the following analyses within the delimiters:

{wrapped_context}
"""

        try:
            # Call LLMClient.generate() - using singleton, no direct model loading
            # Generation runs without timeout - lets the model complete its response
            response = self._llm_client.generate(
                prompt=prompt,
                temperature=self.temperature,
                max_new_tokens=1024
            )

            # Extract JSON from response
            aggregation_result = self._extract_json_from_response(response)

            if aggregation_result is None:
                return {
                    "success": False,
                    "degraded": True,
                    "confidence_in_legitimacy": None,
                    "findings": all_findings,
                    "coverage_limits": all_coverage_limits,
                    "branch_errors": branch_errors,
                    "structured_result": {
                        "summary": "Could not extract valid JSON from LLM response",
                        "raw_response": response[:500]  # Truncate for logging
                    },
                    "error": "Could not parse LLM response as JSON"
                }

            # Validate JSON against schema
            try:
                validated = validate_llm_json(json.dumps(aggregation_result), self.JSON_SCHEMA)
            except ValueError as e:
                return {
                    "success": False,
                    "degraded": True,
                    "confidence_in_legitimacy": None,
                    "findings": all_findings,
                    "coverage_limits": all_coverage_limits,
                    "branch_errors": branch_errors,
                    "structured_result": {
                        "summary": "LLM response failed validation",
                        "validation_error": str(e)
                    },
                    "error": f"Invalid JSON from LLM: {str(e)}"
                }

            # Extract and validate confidence_in_legitimacy
            confidence = validated.get("confidence_in_legitimacy")

            # If confidence is present but invalid, set to None
            if confidence is not None:
                # validate_llm_json already checked type and bounds
                # Double-check it's actually a float in range
                if not isinstance(confidence, (int, float)) or confidence < 0.0 or confidence > 1.0:
                    confidence = None

            return {
                "success": True,
                "degraded": False,
                "confidence_in_legitimacy": confidence,
                "findings": all_findings,
                "coverage_limits": all_coverage_limits,
                "structured_result": validated,
                "error": None
            }

        except Exception as e:
            logger.error(f"Error during aggregation: {str(e)}")
            return {
                "success": False,
                "degraded": True,
                "confidence_in_legitimacy": None,
                "findings": all_findings,
                "coverage_limits": all_coverage_limits,
                "branch_errors": branch_errors,
                "structured_result": None,
                "error": str(e)
            }

    def _extract_json_from_response(self, response: str) -> Optional[Dict[str, Any]]:
        """Extract JSON from LLM response."""
        try:
            # Try to find JSON in response
            json_match = re.search(r'\{[\s\S]*\}', response)
            if json_match:
                result = json.loads(json_match.group())
                return result
        except json.JSONDecodeError:
            logger.warning("Could not parse JSON from aggregation response")

        return None


def aggregate_analyses(
    attachment_result: BranchResult,
    url_result: BranchResult,
    content_result: BranchResult,
    temperature: float = 0.1
) -> Dict[str, Any]:
    """
    Convenience function to aggregate analyses.

    Args:
        attachment_result: BranchResult from AttachmentAnalyzer
        url_result: BranchResult from URLAnalyzer
        content_result: BranchResult from ContentAnalyzer
        temperature: LLM temperature (0.0-1.0)

    Returns:
        Aggregation result dictionary
    """
    aggregator = LLMAggregator(temperature=temperature)
    return aggregator.aggregate_analyses(attachment_result, url_result, content_result)


if __name__ == "__main__":
    import sys
    import json

    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    print("=" * 60)
    print("LLM Aggregator - Test Module")
    print("=" * 60)

    # Test with mock BranchResults (no LLM loading)
    from analysis.contracts import BranchResult, BranchStatus

    attachment_result = BranchResult(
        status=BranchStatus.SUCCESS,
        confidence_in_legitimacy=None,
        findings=["Attachment analysis completed", "No threats detected"],
        coverage_limits=["Images analyzed by metadata only"]
    )

    url_result = BranchResult(
        status=BranchStatus.SUCCESS,
        confidence_in_legitimacy=None,
        findings=["URL analysis completed", "2 URLs checked", "No malicious URLs"],
        coverage_limits=["Redirect chains not followed"]
    )

    content_result = BranchResult(
        status=BranchStatus.SUCCESS,
        confidence_in_legitimacy=None,
        findings=["Content analysis completed", "Sender verified"],
        coverage_limits=[]
    )

    aggregator = LLMAggregator()
    result = aggregator.aggregate_analyses(attachment_result, url_result, content_result)

    print("\n" + "=" * 60)
    print("AGGREGATION RESULT")
    print("=" * 60)
    print(json.dumps(result, indent=2, default=str))