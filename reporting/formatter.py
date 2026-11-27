"""
Report Formatter Module
Formats analysis results for clear, concise console output
"""
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from textwrap import wrap

logger = logging.getLogger(__name__)


class ReportFormatter:
    """Formats analysis results for display"""

    # Color codes for terminal
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    CYAN = "\033[96m"
    RESET = "\033[0m"

    def __init__(self, use_colors: bool = True):
        self.use_colors = use_colors

    def _color(self, text: str, color: str) -> str:
        """Apply color to text if enabled"""
        if self.use_colors:
            return f"{color}{text}{self.RESET}"
        return text

    def format_header(self, title: str, width: int = 70) -> str:
        """Format a section header"""
        line = "=" * width
        return f"\n{line}\n{title.center(width)}\n{line}"

    def format_summary(self, result: Dict[str, Any]) -> str:
        """Format a one-line summary"""
        email_id = result.get("email_id", "N/A")
        subject = result.get("subject", "N/A")[:50] + "..." if len(result.get("subject", "")) > 50 else ""
        sender = result.get("sender", "N/A")
        summary = result.get("summary", {})

        status = summary.get("overall_status", "UNKNOWN")
        risk_score = summary.get("risk_score")
        decision = summary.get("final_decision", "UNKNOWN")
        degraded = summary.get("degraded", False)

        # Color code based on status
        if status == "QUARANTINED":
            status_color = self.RED
            status_text = "QUARANTINED"
        elif status == "ALLOWED":
            status_color = self.GREEN
            status_text = "ALLOWED"
        else:
            status_color = self.YELLOW
            status_text = "PENDING"

        # Format risk score with N/A handling
        # If None or degraded, show "N/A (analyse incomplète)"
        if risk_score is None or degraded:
            risk_score_text = "N/A (analyse incomplète)"
        else:
            risk_score_text = f"{risk_score:.2%}"

        # Add degraded indicator if applicable
        degraded_text = " (dégradé)" if degraded else ""

        return f"""
{self._color(f"  Email #{email_id}", self.CYAN)}
  {self._color(f"From: {sender}", self.BLUE)}
  Subject: {subject}
  Status: {self._color(status_text, status_color)}{degraded_text} | Risk Score: {risk_score_text} | Decision: {decision}
  {"-" * 60}
"""

    def format_email_info(self, result: Dict[str, Any]) -> str:
        """Format extracted email information"""
        email_id = result.get("email_id", "N/A")
        subject = result.get("subject", "N/A")
        sender = result.get("sender", "N/A")
        timestamp = result.get("analysis_timestamp", "N/A")
        body = result.get("body", "")
        body_html = result.get("body_html", "")

        lines = [
            self._color("EMAIL INFORMATION", self.CYAN),
            f"  ID: {email_id}",
            f"  Subject: {subject}",
            f"  Sender: {sender}",
            f"  Analysis Time: {timestamp}",
        ]

        # Add body if present
        if body:
            lines.append("")
            lines.append(self._color("  BODY:", self.CYAN))
            # Truncate long bodies
            body_preview = body[:500] + "..." if len(body) > 500 else body
            for line in body_preview.split('\n')[:20]:  # Max 20 lines
                lines.append(f"    {line}")

        return "\n".join(lines)

    def format_history(self, sender: str, history: List[Dict[str, Any]]) -> str:
        """Format email history for a sender"""
        if not history:
            return ""

        lines = [
            self._color("\nSENDER EMAIL HISTORY", self.YELLOW),
            f"  Found {len(history)} previous email(s) from {sender}",
        ]

        for h in history[:5]:  # Show max 5 history items
            hist_time = h.get("received_at", "N/A")
            hist_subject = h.get("subject", "N/A")[:40]
            lines.append(f"  - [{hist_time}] {hist_subject}")

        return "\n".join(lines)

    def format_url_scan(self, url_result: Dict[str, Any]) -> str:
        """Format URL scan result"""
        url = url_result.get("url", "N/A")
        safe = url_result.get("safe")
        threat_found = url_result.get("threat_found", False)
        threat_level = url_result.get("threat_level", "UNKNOWN")
        scan_details = url_result.get("scan_details", {})

        # Determine color based on threat level
        if threat_found or not safe:
            status_color = self.RED
            status_text = "THREAT DETECTED"
        elif threat_level == "MEDIUM":
            status_color = self.YELLOW
            status_text = "SUSPICIOUS"
        else:
            status_color = self.GREEN
            status_text = "SAFE"

        hostname = scan_details.get("hostname", "N/A")
        suspicious = scan_details.get("suspicious_indicators", [])

        lines = [
            self._color(f"\n  URL SCAN: {url[:50]}...", self.CYAN),
            f"    Hostname: {hostname}",
            f"    Status: {self._color(status_text, status_color)}",
            f"    Threat Level: {threat_level}",
        ]

        if suspicious:
            lines.append(f"    Suspicious Indicators: {', '.join(suspicious[:3])}")

        return "\n".join(lines)

    def format_attachment_scan(self, att_result: Dict[str, Any]) -> str:
        """Format attachment scan result"""
        filename = att_result.get("filename", "N/A")
        size = att_result.get("size_bytes", 0)
        threat_found = att_result.get("threat_found", False)
        threat_level = att_result.get("threat_level", "UNKNOWN")
        scan_details = att_result.get("scan_details", {})

        if threat_found and threat_level == "CRITICAL":
            status_color = self.RED
            status_text = "MALICIOUS"
        elif threat_found or threat_level == "MEDIUM":
            status_color = self.YELLOW
            status_text = "SUSPICIOUS"
        else:
            status_color = self.GREEN
            status_text = "SAFE"

        ext = att_result.get("extension", "N/A")

        lines = [
            self._color(f"\n  ATTACHMENT: {filename}", self.CYAN),
            f"    Size: {size:,} bytes",
            f"    Extension: {ext}",
            f"    Status: {self._color(status_text, status_color)}",
            f"    Threat Level: {threat_level}",
        ]

        if scan_details.get("suspicious_extension"):
            lines.append(f"    Risk: {scan_details.get('risk', 'Unknown')}")

        return "\n".join(lines)

    def format_image_scan(self, img_result: Dict[str, Any]) -> str:
        """Format image scan result"""
        img_type = img_result.get("image_type", "N/A")
        threat_found = img_result.get("threat_found", False)

        if threat_found:
            status_color = self.RED
            status_text = "THREAT DETECTED"
        else:
            status_color = self.GREEN
            status_text = "SAFE"

        return f"""
  {self._color("IMAGE SCAN", self.CYAN)}
    Type: {img_type}
    Status: {self._color(status_text, status_color)}
"""

    def format_content_scan(self, content_result: Dict[str, Any]) -> str:
        """Format content scan result"""
        threat_found = content_result.get("threat_found", False)
        indicators = content_result.get("indicators", [])
        details = content_result.get("details", {})
        threat_level = content_result.get("threat_level", "UNKNOWN")

        if threat_found:
            status_color = self.RED
            status_text = "THREAT DETECTED"
        else:
            status_color = self.GREEN
            status_text = "CLEAN"

        sender_domain = details.get("sender_domain", "N/A")

        lines = [
            self._color("\n  CONTENT ANALYSIS", self.CYAN),
            f"    Sender Domain: {sender_domain}",
            f"    Status: {self._color(status_text, status_color)}",
            f"    Threat Level: {threat_level}",
        ]

        if indicators:
            lines.append(f"    Indicators: {', '.join(indicators)}")

        return "\n".join(lines)

    def format_llm_analysis(self, info_result: Dict[str, Any]) -> str:
        """Format LLM analysis result"""
        if not info_result.get("success"):
            return f"\n  {self._color('LLM ANALYSIS: FAILED', self.RED)}\n    Error: {info_result.get('error', 'Unknown')}"

        structured = info_result.get("structured_result", {})

        threat_level = structured.get("threat_level", "UNKNOWN")
        email_type = structured.get("email_type", "UNKNOWN")
        risk_score = structured.get("risk_score")

        # Color based on threat level
        if threat_level in ["HIGH", "CRITICAL"]:
            status_color = self.RED
        elif threat_level == "MEDIUM":
            status_color = self.YELLOW
        else:
            status_color = self.GREEN

        # Get extracted entities
        entities = structured.get("extracted_entities", {})
        urls = entities.get("urls", [])
        attachments = entities.get("attachments", [])
        emails = entities.get("emails", [])

        analysis_notes = structured.get("analysis_notes", "")
        evidence = structured.get("evidence_for_score", [])

        # Format risk score with N/A handling
        risk_score_text = f"{risk_score:.2%}" if risk_score is not None else "N/A (analyse incomplète)"

        lines = [
            self._color("\n  LLM ANALYSIS", self.CYAN),
            f"    Threat Level: {self._color(threat_level, status_color)}",
            f"    Email Type: {email_type}",
            f"    Risk Score: {risk_score_text}",
            f"\n    Extracted Entities:",
            f"      URLs found: {len(urls)}",
            f"      Attachments: {len(attachments)}",
            f"      Email addresses: {len(emails)}",
        ]

        # Add evidence
        if evidence:
            lines.append(f"\n    Scoring Evidence:")
            for ev in evidence[:5]:
                lines.append(f"      - {ev}")

        if analysis_notes:
            lines.append(f"\n    Analysis Notes:")
            for line in wrap(analysis_notes, width=60):
                lines.append(f"      {line}")

        return "\n".join(lines)

    def format_decision(self, decision_result: Dict[str, Any]) -> str:
        """Format decision result"""
        if not decision_result.get("success"):
            return f"\n  {self._color('DECISION: FAILED', self.RED)}"

        final_score = decision_result.get("final_score", 0.0)
        score_breakdown = decision_result.get("score_breakdown", {})
        decision = decision_result.get("decision", "UNKNOWN")
        reason = decision_result.get("reason", "")

        # Color based on decision
        if decision == "QUARANTINE":
            status_color = self.RED
            status_text = "QUARANTINE"
        else:
            status_color = self.GREEN
            status_text = "ALLOW"

        lines = [
            self._color("\n  DECISION", self.CYAN),
            f"    Final Score: {final_score:.2%}",
            f"    Decision: {self._color(status_text, status_color)}",
            f"    Reason: {reason}",
            f"\n    Score Breakdown:",
            f"      Info Extraction: {score_breakdown.get('info_extraction', 0):.2%}",
            f"      URL Scan: {score_breakdown.get('url_scan', 0):.2%}",
            f"      Attachment Scan: {score_breakdown.get('attachment_scan', 0):.2%}",
            f"      Content Scan: {score_breakdown.get('content_scan', 0):.2%}",
        ]

        return "\n".join(lines)

    def format_error(self, error: str) -> str:
        """Format error message"""
        return f"\n  {self._color('ERROR', self.RED)}: {error}"

    def generate_full_report(self, result: Dict[str, Any]) -> str:
        """Generate a complete formatted report"""
        parts = []

        # Email info
        parts.append(self.format_header("EMAIL ANALYSIS REPORT"))
        parts.append(self.format_email_info(result))
        parts.append(self.format_summary(result))

        # Email history
        sender = result.get("sender", "")
        parts.append(self.format_history(sender, []))  # History would need to be passed

        # LLM Analysis - use parallel_analyses instead of steps
        info_result = result.get("parallel_analyses", {}).get("content", {})
        parts.append(self.format_llm_analysis(info_result))

        # Scanning results - use parallel_analyses instead of steps
        scan_result = result.get("parallel_analyses", {}).get("url", {})
        parts.append(self.format_header("SCAN RESULTS"))

        # URL scans
        url_scans = scan_result.get("urls", [])
        if url_scans:
            parts.append(self._color("\n  URL ANALYSIS", self.CYAN))
            for url in url_scans:
                parts.append(self.format_url_scan(url))

        # Attachment scans
        att_scans = result.get("parallel_analyses", {}).get("attachment", {}).get("attachments", [])
        if att_scans:
            parts.append(self._color("\n  ATTACHMENT ANALYSIS", self.CYAN))
            for att in att_scans:
                parts.append(self.format_attachment_scan(att))

        # Image scans
        img_scans = result.get("parallel_analyses", {}).get("attachment", {}).get("images", [])
        if img_scans:
            parts.append(self._color("\n  IMAGE ANALYSIS", self.CYAN))
            for img in img_scans:
                parts.append(self.format_image_scan(img))

        # Content scans
        content_scans = result.get("parallel_analyses", {}).get("content", {}).get("content_items", [])
        if content_scans:
            parts.append(self._color("\n  CONTENT ANALYSIS", self.CYAN))
            for content in content_scans:
                parts.append(self.format_content_scan(content))

        # Decision - use aggregation instead of steps.decision
        decision_result = result.get("aggregation", {})
        parts.append(self.format_decision(decision_result))

        # Footer
        parts.append(self.format_header("END OF REPORT"))

        return "\n".join(parts)

    def generate_concise_report(self, result: Dict[str, Any]) -> str:
        """Generate a concise one-page report"""
        parts = []

        # Header
        parts.append(self._color("=" * 70, self.CYAN))
        parts.append("EMAIL SECURITY ANALYSIS REPORT".center(70))
        parts.append(self._color("=" * 70, self.CYAN))

        # Key info
        email_id = result.get("email_id", "N/A")
        subject = result.get("subject", "N/A")
        sender = result.get("sender", "N/A")
        summary = result.get("summary", {})

        status = summary.get("overall_status", "UNKNOWN")
        risk_score = summary.get("risk_score")
        decision = summary.get("final_decision", "UNKNOWN")
        degraded = summary.get("degraded", False)

        # Color status
        if status == "QUARANTINED":
            status_color = self.RED
            status_text = "QUARANTINED"
        elif status == "ALLOWED":
            status_color = self.GREEN
            status_text = "ALLOWED"
        else:
            status_color = self.YELLOW
            status_text = "PENDING"

        # Format risk score with N/A handling
        # If None or degraded, show "N/A (analyse incomplète)"
        if risk_score is None or degraded:
            risk_score_text = "N/A (analyse incomplète)"
        else:
            risk_score_text = f"{risk_score:.1%}"

        # Add degraded indicator
        degraded_text = " (dégradé)" if degraded else ""

        parts.extend([
            f"\n  ID: {email_id}",
            f"  From: {sender}",
            f"  Subject: {subject}",
            f"\n  {self._color('STATUS:', self.CYAN)} {self._color(status_text, status_color)}{degraded_text}",
            f"  {self._color('RISK SCORE:', self.CYAN)} {risk_score_text}",
            f"  {self._color('DECISION:', self.CYAN)} {decision}",
        ])

        # LLM analysis - use parallel_analyses instead of steps
        info_result = result.get("parallel_analyses", {}).get("content", {})
        # Handle both dict and BranchResult formats
        if isinstance(info_result, dict):
            success = info_result.get("success", False)
            structured = info_result.get("structured_result", {}) or {}
        else:
            # BranchResult object
            success = info_result.status.value == "SUCCESS" if hasattr(info_result, 'status') else False
            structured = info_result.structured_result if hasattr(info_result, 'structured_result') else {}

        if success:
            threat_level = structured.get("threat_level", "UNKNOWN") if isinstance(structured, dict) else "UNKNOWN"
            email_type = structured.get("email_type", "UNKNOWN") if isinstance(structured, dict) else "UNKNOWN"
            risk_score_llm = structured.get("risk_score") if isinstance(structured, dict) else None

            # Format risk score with N/A handling
            risk_score_llm_text = f"{risk_score_llm:.1%}" if risk_score_llm is not None else "N/A (analyse incomplète)"

            parts.extend([
                f"\n  {self._color('LLM ANALYSIS:', self.CYAN)}",
                f"    Threat Level: {self._color(threat_level, status_color)}",
                f"    Type: {email_type}",
                f"    LLM Risk Score: {risk_score_llm_text}",
            ])

        # Scan summary - use parallel_analyses instead of steps
        url_result = result.get("parallel_analyses", {}).get("url", {})
        att_result = result.get("parallel_analyses", {}).get("attachment", {})
        content_result = result.get("parallel_analyses", {}).get("content", {})

        # Handle both dict and BranchResult formats
        url_scans = url_result.get("urls", []) if isinstance(url_result, dict) else []
        att_scans = att_result.get("attachments", []) if isinstance(att_result, dict) else []

        # threat_found from content analysis
        if isinstance(content_result, dict):
            threat_found = content_result.get("threat_found", False)
        elif hasattr(content_result, 'structured_result') and content_result.structured_result:
            threat_found = content_result.structured_result.get("threat_found", False) if isinstance(content_result.structured_result, dict) else False
        else:
            threat_found = False

        parts.extend([
            f"\n  {self._color('SCANS:', self.CYAN)}",
            f"    URLs Scanned: {len(url_scans)}",
            f"    Attachments Scanned: {len(att_scans)}",
            f"    Security Issues Found: {'Yes' if threat_found else 'No'}",
        ])

        # Score breakdown - use aggregation instead of steps.decision
        decision_result = result.get("aggregation", {})
        if decision_result.get("success"):
            breakdown = decision_result.get("score_breakdown", {})
            parts.extend([
                f"\n  {self._color('SCORE BREAKDOWN:', self.CYAN)}",
                f"    Info Extraction: {breakdown.get('info_extraction', 0):.1%}",
                f"    URL Analysis: {breakdown.get('url_scan', 0):.1%}",
                f"    Attachment Analysis: {breakdown.get('attachment_scan', 0):.1%}",
                f"    Content Analysis: {breakdown.get('content_scan', 0):.1%}",
            ])

        # Footer
        parts.append(self._color("\n" + "=" * 70, self.CYAN))
        parts.append(f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
        parts.append(self._color("=" * 70, self.CYAN))

        return "\n".join(parts)


def format_result(result: Dict[str, Any], concise: bool = True) -> str:
    """Convenience function to format a result"""
    formatter = ReportFormatter()
    if concise:
        return formatter.generate_concise_report(result)
    return formatter.generate_full_report(result)