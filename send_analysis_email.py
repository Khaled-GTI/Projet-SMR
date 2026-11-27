"""
Script to send analysis results via email
"""
import sys
import json
import argparse

from database.connection import init_db, SessionLocal
from database.models import Email, AnalysisLog
from analysis.info_extractor import send_analysis_email
from analysis.scanner import send_scan_results_email


def send_analysis_to_email(email_id: int, recipient: str) -> bool:
    """
    Send analysis results for a specific email to recipient
    """
    print(f"Sending analysis for email ID {email_id} to {recipient}")

    # Get email data
    db = SessionLocal()
    try:
        email = db.query(Email).filter_by(id=email_id).first()
        if not email:
            print("Email not found")
            return False

        # Get all analysis logs for this email
        logs = db.query(AnalysisLog).filter_by(email_id=email_id).all()
    finally:
        db.close()

    # Compile results
    results = {
        "email_subject": email.subject,
        "sender": email.sender_email,
        "received_at": email.received_at.isoformat() if email.received_at else None,
        "status": email.status,
        "decision": email.decision,
        "score": email.score,
        "logs": [{
            "type": log.analysis_type,
            "result": log.result,
            "created_at": log.created_at.isoformat() if log.created_at else None
        } for log in logs]
    }

    # Send via email module
    return send_analysis_email(recipient, results, email)


def main():
    parser = argparse.ArgumentParser(description="Send analysis results via email")
    parser.add_argument("--email-id", type=int, required=True, help="Email ID to analyze")
    parser.add_argument("--to", type=str, required=True, help="Recipient email address")
    parser.add_argument("--scan-only", action="store_true", help="Send scan results only")

    args = parser.parse_args()

    init_db()

    success = send_analysis_to_email(args.email_id, args.to)

    if success:
        print(f"\nAnalysis sent successfully to {args.to}")
        return 0
    else:
        print("\nFailed to send analysis")
        return 1


if __name__ == "__main__":
    sys.exit(main())