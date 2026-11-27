"""
Database Schema Migration Script
Adds new columns to support parallel analysis and final decision making

This script adds the following:
- Email table: confidence_in_legitimacy (nullable), final_decision (nullable), status
- Email table indexes: ix_emails_final_decision, ix_emails_status
- Url table: index ix_urls_url_hash on url_hash (if not already created by model)
- Attachment table: no new columns (schema already complete)

All migrations are idempotent - can be run multiple times safely.
"""
import logging
from sqlalchemy import text, Column, String, Text, Boolean, Integer, DateTime, Float
from database.connection import engine, Base
from database.models import Email, Attachment, Url, EmailThread, AnalysisLog

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def check_column_exists(table_name: str, column_name: str) -> bool:
    """Check if a column exists in a table"""
    with engine.connect() as conn:
        result = conn.execute(text("""
            SELECT column_name
            FROM information_schema.columns
            WHERE table_name = :table_name AND column_name = :column_name
        """), {"table_name": table_name, "column_name": column_name})
        return result.fetchone() is not None


def get_column_details(table_name: str, column_name: str) -> dict:
    """Get column details including default and nullable"""
    with engine.connect() as conn:
        result = conn.execute(text("""
            SELECT data_type, is_nullable, column_default
            FROM information_schema.columns
            WHERE table_name = :table_name AND column_name = :column_name
        """), {"table_name": table_name, "column_name": column_name})
        row = result.fetchone()
        if row:
            return {"data_type": row[0], "is_nullable": row[1], "column_default": row[2]}
        return None


def check_index_exists(table_name: str, index_name: str) -> bool:
    """Check if an index exists in a table"""
    with engine.connect() as conn:
        result = conn.execute(text("""
            SELECT indexname
            FROM pg_indexes
            WHERE tablename = :table_name AND indexname = :index_name
        """), {"table_name": table_name, "index_name": index_name})
        return result.fetchone() is not None


def add_column_if_not_exists(table_name: str, column_name: str, column_def: str):
    """Add a column to a table if it doesn't exist"""
    with engine.connect() as conn:
        if not check_column_exists(table_name, column_name):
            sql = text(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_def}")
            conn.execute(sql)
            conn.commit()
            logger.info(f"Added column {column_name} to {table_name}")
        else:
            logger.info(f"Column {column_name} already exists in {table_name}")


def ensure_column_nullable(table_name: str, column_name: str):
    """Ensure a column is nullable (DROP NOT NULL if column exists and is NOT NULL)"""
    with engine.connect() as conn:
        if check_column_exists(table_name, column_name):
            # Check if column is NOT NULL
            result = conn.execute(text("""
                SELECT is_nullable
                FROM information_schema.columns
                WHERE table_name = :table_name AND column_name = :column_name
            """), {"table_name": table_name, "column_name": column_name})
            row = result.fetchone()
            if row and row[0] == 'NO':
                # Column is NOT NULL, need to DROP NOT NULL
                sql = text(f"ALTER TABLE {table_name} ALTER COLUMN {column_name} DROP NOT NULL")
                conn.execute(sql)
                conn.commit()
                logger.info(f"Made column {table_name}.{column_name} nullable")
            else:
                logger.info(f"Column {table_name}.{column_name} is already nullable")


def remove_column_default(table_name: str, column_name: str):
    """Remove DEFAULT from a column if it exists"""
    with engine.connect() as conn:
        if check_column_exists(table_name, column_name):
            # Check if column has a default
            result = conn.execute(text("""
                SELECT column_default
                FROM information_schema.columns
                WHERE table_name = :table_name AND column_name = :column_name
            """), {"table_name": table_name, "column_name": column_name})
            row = result.fetchone()
            if row and row[0] is not None:
                sql = text(f"ALTER TABLE {table_name} ALTER COLUMN {column_name} DROP DEFAULT")
                conn.execute(sql)
                conn.commit()
                logger.info(f"Removed DEFAULT from {table_name}.{column_name}")
            else:
                logger.info(f"No DEFAULT on {table_name}.{column_name}")


def add_index_if_not_exists(table_name: str, index_name: str, column_name: str):
    """Add an index to a table if it doesn't exist (idempotent)"""
    with engine.connect() as conn:
        if not check_index_exists(table_name, index_name):
            sql = text(f"CREATE INDEX {index_name} ON {table_name} ({column_name})")
            conn.execute(sql)
            conn.commit()
            logger.info(f"Created index {index_name} on {table_name}")
        else:
            logger.info(f"Index {index_name} already exists in {table_name}")


def migrate_urls():
    """Migrate urls table columns (idempotent)"""
    logger.info("Starting urls table migration...")

    # title: String(255), nullable=True
    add_column_if_not_exists('urls', 'title', 'VARCHAR(255)')

    # page_content: Text, nullable=True
    add_column_if_not_exists('urls', 'page_content', 'TEXT')

    # is_downloaded: Boolean, default=False
    add_column_if_not_exists('urls', 'is_downloaded', 'BOOLEAN DEFAULT false')
    ensure_column_nullable('urls', 'is_downloaded')
    remove_column_default('urls', 'is_downloaded')

    # download_error: Text, nullable=True
    add_column_if_not_exists('urls', 'download_error', 'TEXT')

    # http_status: Integer, nullable=True
    add_column_if_not_exists('urls', 'http_status', 'INTEGER')

    # content_type: String(100), nullable=True
    add_column_if_not_exists('urls', 'content_type', 'VARCHAR(100)')

    # downloaded_at: DateTime, nullable=True
    add_column_if_not_exists('urls', 'downloaded_at', 'TIMESTAMP')

    # ix_urls_url_hash index (already exists in current db, verified)
    add_index_if_not_exists('urls', 'ix_urls_url_hash', 'url_hash')

    logger.info("Urls table migration completed")


def migrate_attachments():
    """Migrate attachments table columns (idempotent)"""
    logger.info("Starting attachments table migration...")

    # data_base64: Text, nullable=True
    add_column_if_not_exists('attachments', 'data_base64', 'TEXT')

    # file_path: String(500), nullable=True
    add_column_if_not_exists('attachments', 'file_path', 'VARCHAR(500)')

    # content_id: String(255), nullable=True
    add_column_if_not_exists('attachments', 'content_id', 'VARCHAR(255)')

    # is_inline: Boolean, default=False
    add_column_if_not_exists('attachments', 'is_inline', 'BOOLEAN DEFAULT false')
    ensure_column_nullable('attachments', 'is_inline')
    remove_column_default('attachments', 'is_inline')

    # is_downloaded: Boolean, default=False
    add_column_if_not_exists('attachments', 'is_downloaded', 'BOOLEAN DEFAULT false')
    ensure_column_nullable('attachments', 'is_downloaded')
    remove_column_default('attachments', 'is_downloaded')

    # download_error: Text, nullable=True
    add_column_if_not_exists('attachments', 'download_error', 'TEXT')

    # local_path: String(500), nullable=True
    add_column_if_not_exists('attachments', 'local_path', 'VARCHAR(500)')

    # scanned: Boolean, default=False
    add_column_if_not_exists('attachments', 'scanned', 'BOOLEAN DEFAULT false')

    # scan_result: Text, nullable=True
    add_column_if_not_exists('attachments', 'scan_result', 'TEXT')

    # malicious: Boolean, default=False
    add_column_if_not_exists('attachments', 'malicious', 'BOOLEAN DEFAULT false')

    # summary_concise: Text, nullable=True
    add_column_if_not_exists('attachments', 'summary_concise', 'TEXT')

    # summary_detailed: Text, nullable=True
    add_column_if_not_exists('attachments', 'summary_detailed', 'TEXT')

    # created_at: DateTime, default=utcnow
    add_column_if_not_exists('attachments', 'created_at', 'TIMESTAMP')

    # downloaded_at: DateTime, nullable=True
    add_column_if_not_exists('attachments', 'downloaded_at', 'TIMESTAMP')

    logger.info("Attachments table migration completed")


def migrate():
    """Run all migrations (idempotent)"""
    logger.info("Starting database migration...")

    # Migrate urls table columns
    migrate_urls()

    # Migrate attachments table columns
    migrate_attachments()

    # Add new columns to Email table for final decision making (nullable, no defaults)
    email_columns = {
        'confidence_in_legitimacy': 'FLOAT',
        'final_decision': 'VARCHAR(50)',
        'status': 'VARCHAR(50) DEFAULT \'NEW\'',
    }

    for col_name, col_def in email_columns.items():
        add_column_if_not_exists('emails', col_name, col_def)

    # Ensure columns are nullable and have no default (idempotent)
    # Run AFTER adding columns to handle both new and existing columns
    ensure_column_nullable('emails', 'confidence_in_legitimacy')
    ensure_column_nullable('emails', 'final_decision')
    remove_column_default('emails', 'confidence_in_legitimacy')
    remove_column_default('emails', 'final_decision')

    # Add indexes
    add_index_if_not_exists('emails', 'ix_emails_final_decision', 'final_decision')
    add_index_if_not_exists('emails', 'ix_emails_status', 'status')

    logger.info("Database migration completed successfully!")


def rollback():
    """Rollback migrations (optional)"""
    logger.warning("Rollback not implemented - manual SQL required")


if __name__ == "__main__":
    migrate()