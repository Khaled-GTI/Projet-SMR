# Email Analyzer - Main Application
"""
Main entry point for the email analysis system
"""
import logging
import sys
import time
from datetime import datetime

from database.connection import init_db, engine
from gmail.email_fetcher import fetch_most_recent_email
from config.settings import settings

# Configure logging
logging.basicConfig(
    level=getattr(logging, settings.LOG_LEVEL),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout)
    ]
)

logger = logging.getLogger(__name__)


def main():
    """Main application entry point"""
    print("=" * 60)
    print("Email Analyzer System")
    print("Start Time:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    print("=" * 60)

    # Initialize database
    print("\n[1/4] Initializing database...")
    try:
        init_db()
        print("      Database initialized successfully.")
    except Exception as e:
        logger.error(f"Database initialization failed: {str(e)}")
        print("      ERROR: Could not initialize database.")
        print(f"      Please check your PostgreSQL connection in config/.env")
        return 1

    # Test Gmail connection
    print("\n[2/4] Testing Gmail API connection...")
    try:
        from gmail.gmail_client import GmailClient
        client = GmailClient()
        client.authenticate()
        print("      Gmail API authentication successful.")
    except Exception as e:
        logger.error(f"Gmail authentication failed: {str(e)}")
        print("      ERROR: Gmail authentication failed.")
        print("      Please check your credentials in config/client_secret.json")
        return 1

    # Fetch and process the last unread email
    print("\n[3/4] Checking for the most recent email (read or unread)...")
    try:
        email = fetch_most_recent_email()
        if email:
            print(f"      Found email to process: {email.subject}")
            print(f"      From: {email.sender_email}")
        else:
            print("      No emails found.")
    except Exception as e:
        logger.exception("Email fetching failed")
        print(f"      ERROR: {type(e).__name__}: {e}")
        return 1

    # Summary
    print("\n[4/4] Processing complete.")
    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Email processed: {1 if email else 0}")
    print("=" * 60)

    return 0


if __name__ == "__main__":
    sys.exit(main())