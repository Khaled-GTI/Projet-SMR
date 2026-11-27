"""
Decision Engine Module
Calculates risk score and makes quarantine/allow decisions
"""
import logging
from datetime import datetime
from typing import Dict, Any, List, Optional

from database.connection import SessionLocal
from database.models import Email, AnalysisLog

logger = logging.getLogger(__name__)


class DecisionEngine:
    """Makes security decisions based on analysis results"""

    # Configuration thresholds
    THREAT_SCORE_QUARANTINE = 0.7  # Score >= 0.7 -> Quarantine
    THREAT_SCORE_ALLOW = 0.3       # Score < 0.3 -> Allow
    THREAT_SCORE_REVIEW = 0.5      # Score in [0.3, 0.7] -> Manual review
    MAX_ANALYSIS_LOGS = 100        # Maximum logs to consider for scoring

    def __init__(self):
        self.db = SessionLocal()

    def analyze_and_decide(self, email_id: int) -> Dict[str, Any]:
        """
        Analyze all available data and make a decision
        Returns complete decision with score and reasoning
        """
        email = self.db.query(Email).filter_by(id=email_id).first()

        if not email:
            return {
                "success": False,
                "error": "Email not found",
                "email_id": email_id
            }

        # Get all analysis logs for this email
        analysis_logs = self.db.query(AnalysisLog).filter_by(
            email_id=email_id
        ).order_by(AnalysisLog.created_at.desc()).limit(self.MAX_ANALYSIS_LOGS).all()

        # Calculate weighted score
        score_data = self._calculate_weighted_score(analysis_logs)

        # Make decision
        decision = self._make_decision(score_data["final_score"])

        # Update email record
        email.score = score_data["final_score"]
        email.decision = decision["decision"]
        email.status = "QUARANTINED" if decision["decision"] == "QUARANTINE" else "ALLOWED"
        email.updated_at = datetime.utcnow()

        self.db.commit()

        # Create final decision log
        decision_log = self._create_decision_log(
            email_id=email_id,
            score_data=score_data,
            decision=decision
        )

        return {
            "success": True,
            "email_id": email_id,
            "email_subject": email.subject,
            "final_score": score_data["final_score"],
            "score_breakdown": score_data["breakdown"],
            "decision": decision["decision"],
            "reason": decision["reason"],
            "log_id": decision_log.id,
            "timestamp": datetime.utcnow().isoformat()
        }

    def _calculate_weighted_score(self, analysis_logs: List[AnalysisLog]) -> Dict[str, Any]:
        """Calculate weighted risk score from analysis logs"""
        scores = {
            "info_extraction": 0.0,
            "url_scan": 0.0,
            "attachment_scan": 0.0,
            "content_scan": 0.0
        }

        weights = {
            "info_extraction": 0.4,
            "url_scan": 0.3,
            "attachment_scan": 0.25,
            "content_scan": 0.05
        }

        for log in analysis_logs:
            analysis_type = log.analysis_type
            result = log.result

            if not isinstance(result, dict):
                continue

            # Extract score from different analysis types
            if "structured_result" in result:
                # Info extraction result
                threat_level = result["structured_result"].get("threat_level", "LOW")
                scores["info_extraction"] = self._threat_level_to_score(threat_level)

            elif "url_scans" in result or "attachment_scans" in result:
                # Scanner result - overall_risk_score
                scores["url_scan"] = result.get("overall_risk_score", 0.0) * 0.7
                scores["attachment_scan"] = result.get("overall_risk_score", 0.0) * 0.3

            elif "content_scans" in result:
                # Content scan
                for content_scan in result.get("content_scans", []):
                    if content_scan.get("malicious"):
                        scores["content_scan"] = max(scores["content_scan"], 0.5)

        # Calculate weighted final score
        final_score = sum(scores[k] * weights[k] for k in scores)

        return {
            "final_score": round(final_score, 4),
            "breakdown": {k: round(v, 4) for k, v in scores.items()},
            "weights": weights,
            "log_count": len(analysis_logs)
        }

    def _threat_level_to_score(self, level: str) -> float:
        """Convert threat level string to numeric score"""
        levels = {
            "LOW": 0.1,
            "MEDIUM": 0.5,
            "HIGH": 0.8,
            "CRITICAL": 1.0
        }
        return levels.get(level.upper(), 0.1)

    def _make_decision(self, score: float) -> Dict[str, Any]:
        """Make allow/quarantine decision based on score"""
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
                "decision": "REVIEW",
                "reason": f"Risk score {score:.2%} is in review zone ({self.THREAT_SCORE_ALLOW:.0%}-{self.THREAT_SCORE_QUARANTINE:.0%})"
            }

    def _create_decision_log(
        self,
        email_id: int,
        score_data: Dict[str, Any],
        decision: Dict[str, Any]
    ) -> AnalysisLog:
        """Create final decision log in database"""
        log = AnalysisLog(
            email_id=email_id,
            analysis_type="DECISION",
            result={
                "final_score": score_data["final_score"],
                "score_breakdown": score_data["breakdown"],
                "decision": decision["decision"],
                "reason": decision["reason"]
            },
            score_contributions=score_data["breakdown"]
        )
        self.db.add(log)
        self.db.commit()
        self.db.refresh(log)
        return log

    def get_email_status(self, email_id: int) -> Optional[Dict[str, Any]]:
        """Get the current status of an email"""
        email = self.db.query(Email).filter_by(id=email_id).first()
        if not email:
            return None

        return {
            "email_id": email.id,
            "subject": email.subject,
            "sender": email.sender_email,
            "status": email.status,
            "decision": email.decision,
            "score": email.score,
            "created_at": email.created_at.isoformat() if email.created_at else None,
            "updated_at": email.updated_at.isoformat() if email.updated_at else None
        }

    def close(self):
        """Close database session"""
        self.db.close()


def process_email_decision(email_id: int) -> Dict[str, Any]:
    """Convenience function to process an email decision"""
    engine = DecisionEngine()
    try:
        return engine.analyze_and_decide(email_id)
    finally:
        engine.close()


def get_email_status(email_id: int) -> Optional[Dict[str, Any]]:
    """Convenience function to get email status"""
    engine = DecisionEngine()
    try:
        return engine.get_email_status(email_id)
    finally:
        engine.close()


def _is_valid_confidence(value: Any) -> bool:
    """Check if confidence is a valid float in [0.0, 1.0]"""
    if value is None:
        return False
    if isinstance(value, bool):
        return False
    if isinstance(value, str):
        return False
    try:
        conf = float(value)
        if isinstance(conf, float) and (conf < 0.0 or conf > 1.0):
            return False
        if conf != conf:  # NaN check
            return False
        if conf == float('inf') or conf == float('-inf'):
            return False
        return True
    except (ValueError, TypeError, OverflowError):
        return False


def _map_decision_to_status(decision: str) -> str:
    """Map decision to email status"""
    mapping = {
        "AUTO_RELEASE": "ALLOWED",
        "HUMAN_VALIDATION": "PENDING_REVIEW",
        "QUARANTINE": "QUARANTINED"
    }
    return mapping.get(decision, decision)


def decide(confidence: Any, degraded: bool = False) -> str:
    """
    Pure function to make email decision based on confidence score.

    Args:
        confidence: Confidence in legitimacy (float in [0.0, 1.0])
        degraded: If True, treat input as degraded (invalid/failed analysis)

    Returns:
        Decision string: "AUTO_RELEASE", "HUMAN_VALIDATION", or "QUARANTINE"
        Never returns "AUTO_RELEASE" when degraded=True
    """
    # If degraded or invalid confidence, strict constraints apply
    if degraded or not _is_valid_confidence(confidence):
        # AUTO_RELEASE is strictly forbidden when degraded
        # If a valid score < 0.50 is provided despite degraded, return QUARANTINE
        # Otherwise return HUMAN_VALIDATION (no fallback score of 0.5)
        if _is_valid_confidence(confidence) and float(confidence) < 0.50:
            return "QUARANTINE"
        return "HUMAN_VALIDATION"

    # Valid confidence in [0.0, 1.0]
    conf = float(confidence)

    if conf >= 0.95:
        return "AUTO_RELEASE"
    elif conf >= 0.50:
        return "HUMAN_VALIDATION"
    else:
        return "QUARANTINE"


if __name__ == "__main__":
    import sys
    import json
    from database.connection import init_db

    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    print("=" * 60)
    print("Decision Engine - Test Module")
    print("=" * 60)

    # Initialize database
    init_db()
    print("Database initialized.")

    # Get first email from database
    db = SessionLocal()
    try:
        email = db.query(Email).first()
        if not email:
            print("\nNo emails found in database. Please run email fetcher first.")
            sys.exit(1)

        print(f"\nProcessing email: {email.subject}")
        print(f"Email ID: {email.id}")

        # Process decision
        engine = DecisionEngine()
        result = engine.analyze_and_decide(email.id)

        print("\n" + "=" * 60)
        print("DECISION RESULT")
        print("=" * 60)
        print(json.dumps(result, indent=2, default=str))

    finally:
        db.close()