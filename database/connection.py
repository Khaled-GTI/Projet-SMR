from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from config.settings import settings

import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Create engine
engine = create_engine(
    settings.DATABASE_URL,
    echo=False,
    pool_pre_ping=True,
    pool_size=5,
    max_overflow=10
)

# Create session
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Create base model
Base = declarative_base()

def get_db():
    """Dependency for getting database session"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def init_db(auto_migrate: bool = True):
    """
    Initialize database tables

    Args:
        auto_migrate: If True, runs schema migration to add any missing columns
    """
    # Import all models here - using models package
    try:
        from database.models import Email, Attachment, Url, EmailThread, AnalysisLog
    except ImportError:
        from models import email, attachment, url, thread, analysis_log
    Base.metadata.create_all(bind=engine)

    # Run migrations if enabled
    if auto_migrate:
        try:
            from database.migrate_schema import migrate
            migrate()
        except Exception as e:
            logger = __import__('logging').getLogger(__name__)
            logger.warning(f"Could not run migration: {e}")