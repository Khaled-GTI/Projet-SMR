"""
Score Calculator Module
Separate scoring module that provides logical, explainable scores
"""
import logging
from datetime import datetime
from typing import Dict, Any, List, Optional

from database.connection import SessionLocal
from database.models import Email, AnalysisLog

logger = logging.getLogger(__name__)


class ScoreCalculator:
    """
    Calculates email risk scores based on multiple analysis factors.
    Provides explainable scores with breakdown.
    """

    # Configuration thresholds
    THREAT_SCORE_QUARANTINE = 0.7
    THREAT_SCORE_ALLOW = 0.3

    def __init__(self):
        self.db = SessionLocal()

    def calculate_risk_score(self, email_id: int) -> Dict[str, Any]:
        """
        Calculate comprehensive risk score for an email

        Returns:
            Dict with score, breakdown, and explanation
        """
        email = self.db.query(Email).filter_by(id=email_id).first()

        if not email:
            return {"success": False, "error": "Email not found"}

        # Get all analysis data
        info_result = self._get_info_extraction_result(email_id)
        scan_result = self._get_scan_result(email_id)

        # Calculate component scores
        scores = self._calculate_all_scores(email, info_result, scan_result)

        # Calculate weighted final score
        final_score = self._calculate_weighted_score(scores)

        # Make decision
        decision = self._make_decision(final_score)

        # Generate explanation
        explanation = self._generate_explanation(scores, final_score)

        # Save to database
        log_id = self._save_score_log(email_id, scores, final_score, decision, explanation)

        return {
            "success": True,
            "email_id": email_id,
            "email_subject": email.subject,
            "risk_score": round(final_score, 4),
            "risk_level": self._get_risk_level(final_score),
            "score_breakdown": {k: round(v, 4) for k, v in scores.items()},
            "weighted_scores": {
                "info_extraction": round(scores.get("info_extraction", 0) * 0.4, 4),
                "url_scan": round(scores.get("url_scan", 0) * 0.3, 4),
                "attachment_scan": round(scores.get("attachment_scan", 0) * 0.25, 4),
                "content_scan": round(scores.get("content_scan", 0) * 0.05, 4),
            },
            "decision": decision["decision"],
            "reason": decision["reason"],
            "explanation": explanation,
            "log_id": log_id,
            "timestamp": datetime.now().isoformat(),
        }

    def _get_info_extraction_result(self, email_id: int) -> Optional[Dict]:
        """Get info extraction result from database"""
        log = self.db.query(AnalysisLog).filter_by(
            email_id=email_id,
            analysis_type="INFO_EXTRACTION"
        ).order_by(AnalysisLog.created_at.desc()).first()

        if log and log.result:
            return log.result.get("structured_result", {})
        return {}

    def _get_scan_result(self, email_id: int) -> Optional[Dict]:
        """Get scan result from database"""
        log = self.db.query(AnalysisLog).filter_by(
            email_id=email_id,
            analysis_type="URL_AND_ATTACHMENT_SCAN"
        ).order_by(AnalysisLog.created_at.desc()).first()

        if log and log.result:
            return log.result
        return {}

    def _calculate_all_scores(
        self,
        email: Email,
        info_result: Dict,
        scan_result: Dict
    ) -> Dict[str, float]:
        """
        Calculate individual component scores
        Returns dict with all component scores
        """
        scores = {
            "info_extraction": 0.0,
            "url_scan": 0.0,
            "attachment_scan": 0.0,
            "content_scan": 0.0,
        }

        # Score from LLM info extraction (40% weight)
        if info_result:
            threat_level = info_result.get("threat_level", "LOW")
            scores["info_extraction"] = self._threat_level_to_score(threat_level)

            # Also check LLM's own risk score
            llm_risk = info_result.get("risk_score", 0.5)
            # Blend LLM score with our threat level assessment
            scores["info_extraction"] = (scores["info_extraction"] + llm_risk) / 2

        # URL scan score (30% weight)
        url_scans = scan_result.get("url_scans", [])
        if url_scans:
            malicious_urls = [u for u in url_scans if u.get("malicious") or u.get("threat_found")]
            suspicious_urls = [u for u in url_scans if u.get("threat_found")]
            if malicious_urls:
                scores["url_scan"] = 0.9  # High score for malicious URLs
            elif suspicious_urls:
                scores["url_scan"] = 0.5  # Medium for suspicious
            else:
                scores["url_scan"] = 0.1  # Low for safe URLs
        else:
            scores["url_scan"] = 0.0  # No URLs = no risk

        # Attachment scan score (25% weight)
        att_scans = scan_result.get("attachment_scans", [])
        if att_scans:
            critical_attachments = [a for a in att_scans if a.get("threat_level") == "CRITICAL"]
            suspicious_attachments = [a for a in att_scans if a.get("threat_level") == "MEDIUM"]

            if critical_attachments:
                scores["attachment_scan"] = 1.0
            elif suspicious_attachments:
                scores["attachment_scan"] = 0.6
            else:
                scores["attachment_scan"] = 0.2  # Documents have minor risk
        else:
            scores["attachment_scan"] = 0.0  # No attachments = no risk

        # Content scan score (5% weight)
        content_scans = scan_result.get("content_scans", [])
        if content_scans:
            for content in content_scans:
                if content.get("malicious"):
                    scores["content_scan"] = max(scores["content_scan"], 0.8)
                elif content.get("indicators"):
                    scores["content_scan"] = max(scores["content_scan"], 0.3)

        return scores

    def _calculate_weighted_score(self, scores: Dict[str, float]) -> float:
        """Calculate final weighted risk score"""
        weights = {
            "info_extraction": 0.4,
            "url_scan": 0.3,
            "attachment_scan": 0.25,
            "content_scan": 0.05,
        }

        final = sum(scores.get(k, 0) * weights[k] for k in weights)
        return round(min(final, 1.0), 4)

    def _get_risk_level(self, score: float) -> str:
        """Convert numeric score to risk level"""
        if score < 0.2:
            return "BENIGN"
        elif score < 0.4:
            return "LOW_RISK"
        elif score < 0.7:
            return "MEDIUM_RISK"
        elif score < 0.85:
            return "HIGH_RISK"
        else:
            return "CRITICAL"

    def _make_decision(self, score: float) -> Dict[str, str]:
        """Make allow/quarantine decision"""
        if score >= self.THREAT_SCORE_QUARANTINE:
            return {
                "decision": "QUARANTINE",
                "reason": f"Risk score {score:.2%} exceeds quarantine threshold ({self.THREAT_SCORE_QUARANTINE:.0%})"
            }
        elif score < self.THREAT_SCORE_ALLOW:
            return {
                "decision": "ALLOW",
                "reason": f"Risk score {score:.2%} is below action threshold ({self.THREAT_SCORE_ALLOW:.0%})"
            }
        else:
            return {
                "decision": "REVIEW",  # Middle zone requires manual review
                "reason": f"Risk score {score:.2%} is in review zone"
            }

    def _threat_level_to_score(self, level: str) -> float:
        """Convert threat level to numeric score"""
        levels = {
            "LOW": 0.15,
            "MEDIUM": 0.45,
            "HIGH": 0.75,
            "CRITICAL": 0.95,
        }
        return levels.get(level.upper(), 0.25)

    def _generate_explanation(self, scores: Dict[str, float], final_score: float) -> str:
        """
        Generate human-readable explanation for the score
        This makes the scoring LOGICAL and EXPLAINABLE
        """
        parts = []

        # Overall assessment
        risk_level = self._get_risk_level(final_score)
        parts.append(f"Overall Assessment: {risk_level.replace('_', ' ')} email")

        # Explain each component
        parts.append("\nScore Breakdown:")

        if scores.get("info_extraction", 0) > 0.5:
            parts.append(f"  - LLM Analysis: HIGH concern (score: {scores['info_extraction']:.0%})")
            parts.append("    * May contain phishing indicators or malicious content")
        else:
            parts.append(f"  - LLM Analysis: Low concern (score: {scores['info_extraction']:.0%})")
            parts.append("    * Content appears legitimate")

        if scores.get("url_scan", 0) > 0.5:
            parts.append(f"  - URLs: HIGH concern (score: {scores['url_scan']:.0%})")
            parts.append("    * Suspicious or malicious links detected")
        else:
            parts.append(f"  - URLs: Low concern (score: {scores['url_scan']:.0%})")
            parts.append("    * URLs appear safe")

        if scores.get("attachment_scan", 0) > 0.3:
            parts.append(f"  - Attachments: MODERATE concern (score: {scores['attachment_scan']:.0%})")
            parts.append("    * Some suspicious file types")
        else:
            parts.append(f"  - Attachments: Low concern (score: {scores['attachment_scan']:.0%})")
            parts.append("    * No dangerous attachments")

        if scores.get("content_scan", 0) > 0.3:
            parts.append(f"  - Content: MODERATE concern (score: {scores['content_scan']:.0%})")
            parts.append("    * Suspicious patterns detected")
        else:
            parts.append(f"  - Content: Low concern (score: {scores['content_scan']:.0%})")
            parts.append("    * Content appears normal")

        # Decision reason
        parts.append(f"\nFinal Score: {final_score:.0%}")
        parts.append(f"Decision: {'Block/Quarantine' if final_score >= self.THREAT_SCORE_QUARANTINE else 'Allow' if final_score < self.THREAT_SCORE_ALLOW else 'Manual Review Required'}")

        return " ".join(parts)

    def _save_score_log(
        self,
        email_id: int,
        scores: Dict[str, float],
        final_score: float,
        decision: Dict[str, str],
        explanation: str
    ) -> int:
        """Save scoring result to database"""
        log = AnalysisLog(
            email_id=email_id,
            analysis_type="SCORE_CALCULATION",
            result={
                "risk_score": final_score,
                "risk_level": self._get_risk_level(final_score),
                "score_breakdown": scores,
                "decision": decision["decision"],
                "explanation": explanation,
            },
            score_contributions=scores
        )
        self.db.add(log)
        self.db.commit()
        self.db.refresh(log)
        return log.id

    def get_email_status(self, email_id: int) -> Optional[Dict[str, Any]]:
        """Get scoring status for an email"""
        result = self.calculate_risk_score(email_id)
        if result.get("success"):
            return {
                "email_id": email_id,
                "risk_score": result["risk_score"],
                "risk_level": result["risk_level"],
                "decision": result["decision"],
                "explanation": result["explanation"],
            }
        return None

    def close(self):
        """Close database session"""
        self.db.close()


def calculate_score(email_id: int) -> Dict[str, Any]:
    """Convenience function to calculate score"""
    calculator = ScoreCalculator()
    try:
        return calculator.calculate_risk_score(email_id)
    finally:
        calculator.close()


if __name__ == "__main__":
    import sys
    from database.connection import init_db

    logging.basicConfig(level=logging.INFO)

    init_db()
    print("Database initialized.")

    if len(sys.argv) < 2:
        print("Usage: python score_calculator.py <email_id>")
        sys.exit(1)

    email_id = int(sys.argv[1])
    calculator = ScoreCalculator()
    try:
        result = calculator.calculate_risk_score(email_id)
        print("\n" + "=" * 60)
        print("SCORE CALCULATION RESULT")
        print("=" * 60)
        print(f"Email ID: {result.get('email_id')}")
        print(f"Subject: {result.get('email_subject')}")
        print(f"\nRisk Score: {result.get('risk_score'):.2%}")
        print(f"Risk Level: {result.get('risk_level')}")
        print(f"\nDecision: {result.get('decision')}")
        print(f"Reason: {result.get('reason')}")
        print(f"\nExplanation:")
        print(result.get('explanation'))
    finally:
        calculator.close()