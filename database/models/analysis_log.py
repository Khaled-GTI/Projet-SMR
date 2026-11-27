from sqlalchemy import Column, Integer, String, Text, DateTime, JSON, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime
from database.connection import Base


class AnalysisLog(Base):
    __tablename__ = "analysis_logs"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id", ondelete="CASCADE"))
    analysis_type = Column(String(50))  # INFO_EXTRACTION, URL_SCAN, ATTACHMENT_SCAN
    result = Column(JSON, default=dict)
    score_contributions = Column(JSON, default=dict)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationship
    email = relationship("Email", back_populates="analysis_logs")

    def __repr__(self):
        return f"<AnalysisLog(id={self.id}, type='{self.analysis_type}', email_id={self.email_id})>"