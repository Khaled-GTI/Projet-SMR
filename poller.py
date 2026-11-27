"""
Email Analyzer - Poller Script
Runs periodically to check for new emails and analyze them
"""
import logging
import sys
import time
from datetime import datetime

from database.connection import init_db, SessionLocal
from database.models import Email, AnalysisLog
from analyze import EmailAnalyzer
from gmail.email_fetcher import fetch_last_unread_email

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class EmailPoller:
    """Polls Gmail for new emails and analyzes them"""

    def __init__(self, check_interval_minutes: int = 5, model_path: str = None):
        self.check_interval_seconds = check_interval_minutes * 60
        self.model_path = model_path
        self.analyzer = None
        self.db = SessionLocal()

    def check_and_analyze(self) -> int:
        """
        Check for new emails and analyze the LAST unread email only
        Returns number of emails analyzed (0 or 1)
        """
        logger.info("Checking for the last unread email...")

        # Fetch the last unread email from Gmail
        email_record = fetch_last_unread_email()

        if not email_record:
            logger.info("No new unread emails to analyze")
            return 0

        logger.info(f"Found last unread email to analyze: {email_record.subject}")

        # Initialize analyzer with model path
        self.analyzer = EmailAnalyzer(model_path=self.model_path)
        analyzed_count = 0

        try:
            logger.info(f"Analyzing email ID {email_record.id}: {email_record.subject}")
            try:
                result = self.analyzer.analyze_single_email(email_record.id)

                if result.get("success"):
                    analyzed_count += 1
                    status = result.get("summary", {}).get("overall_status", "UNKNOWN")
                    score = result.get("summary", {}).get("risk_score", 0)
                    logger.info(f"  -> {status} (score: {score:.2f})")
                else:
                    logger.error(f"  -> Analysis failed: {result.get('error', 'Unknown error')}")

            except Exception as e:
                logger.error(f"  -> Error analyzing email: {str(e)}")
                email_record.status = "ERROR"
                self.db.commit()

        finally:
            if self.analyzer:
                self.analyzer.close()

        return analyzed_count

    def run_forever(self):
        """Run the poller indefinitely"""
        logger.info("=" * 60)
        logger.info("Email Poller - Starting")
        logger.info(f"Check interval: {self.check_interval_seconds / 60} minutes")
        logger.info("=" * 60)

        while True:
            try:
                start_time = datetime.now()
                analyzed = self.check_and_analyze()

                elapsed = (datetime.now() - start_time).total_seconds()
                logger.info(f"Check complete in {elapsed:.1f}s. Analyzed: {analyzed}")

                if analyzed == 0:
                    logger.info(f"Waiting {self.check_interval_seconds}s for next check...")
                else:
                    logger.info("Next check will run after interval...")

                time.sleep(self.check_interval_seconds)

            except KeyboardInterrupt:
                logger.info("Poller stopped by user")
                break
            except Exception as e:
                logger.error(f"Unexpected error: {str(e)}")
                logger.info(f"Waiting {self.check_interval_seconds}s before retry...")
                time.sleep(self.check_interval_seconds)

    def run_once(self) -> int:
        """Run one check and return"""
        return self.check_and_analyze()

    def close(self):
        """Clean up resources"""
        self.db.close()


def main():
    """Main entry point"""
    import argparse
    from config.settings import settings

    parser = argparse.ArgumentParser(description="Email Analyzer Poller")
    parser.add_argument("--once", action="store_true",
                       help="Run once and exit (don't poll)")
    parser.add_argument("--interval", type=int,
                       default=settings.CHECK_INTERVAL_MINUTES,
                       help=f"Check interval in minutes (default: {settings.CHECK_INTERVAL_MINUTES})")
    parser.add_argument("--model-path", type=str, default=None,
                       help=f"Path to Qwen model (default: {settings.LLM_MODEL_PATH})")

    args = parser.parse_args()

    # Initialize database
    print("=" * 60)
    print("Email Analyzer - Poller")
    print("=" * 60)
    print("\nInitializing database...")
    init_db()
    print("Database initialized.")

    # Initialize poller
    model_path = args.model_path or settings.LLM_MODEL_PATH
    poller = EmailPoller(
        check_interval_minutes=args.interval,
        model_path=model_path
    )

    try:
        if args.once:
            # Run once
            analyzed = poller.run_once()
            print(f"\nCompleted. Analyzed {analyzed} email(s).")
        else:
            # Run forever
            poller.run_forever()
    finally:
        poller.close()


if __name__ == "__main__":
    sys.exit(main())