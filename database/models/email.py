from sqlalchemy import Column, Integer, String, Text, DateTime, Float, Boolean, JSON, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime
from database.connection import Base


class Email(Base):
    __tablename__ = "emails"

    id = Column(Integer, primary_key=True, index=True)
    gmail_thread_id = Column(String(255), index=True)
    gmail_message_id = Column(String(255), unique=True, index=True)
    sender_email = Column(String(255))
    sender_name = Column(String(255))
    subject = Column(Text)
    body = Column(Text)
    body_html = Column(Text)
    received_at = Column(DateTime, default=datetime.utcnow)
    labels = Column(JSON, default=dict)
    status = Column(String(50), default="NEW")  # NEW, ANALYZING, PENDING_REVIEW, QUARANTINED, ALLOWED
    score = Column(Float, nullable=True)
    decision = Column(String(50), nullable=True)  # ALLOW, QUARANTINE

    # New columns for parallel analysis pipeline (nullable, no defaults)
    confidence_in_legitimacy = Column(Float, nullable=True)  # 0.0-1.0 (legitimacy confidence)
    final_decision = Column(String(50), nullable=True)  # AUTO_RELEASE, HUMAN_VALIDATION, QUARANTINE

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Relationships
    attachments = relationship("Attachment", back_populates="email", cascade="all, delete-orphan")
    urls = relationship("Url", back_populates="email", cascade="all, delete-orphan")
    analysis_logs = relationship("AnalysisLog", back_populates="email", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Email(id={self.id}, subject='{self.subject}', sender='{self.sender_email}')>"