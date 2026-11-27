from sqlalchemy import Column, Integer, String, Text, DateTime, Boolean, JSON, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime
from database.connection import Base


class Url(Base):
    __tablename__ = "urls"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id", ondelete="CASCADE"))
    url = Column(Text)
    url_hash = Column(String(64), index=True)
    title = Column(String(255), nullable=True)
    page_content = Column(Text, nullable=True)
    is_downloaded = Column(Boolean, default=False)
    download_error = Column(Text, nullable=True)
    http_status = Column(Integer, nullable=True)
    content_type = Column(String(100), nullable=True)
    safe = Column(Boolean, default=None)
    scan_result = Column(Text, nullable=True)
    malicious = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    downloaded_at = Column(DateTime, nullable=True)

    # Relationship
    email = relationship("Email", back_populates="urls")

    def __repr__(self):
        return f"<Url(id={self.id}, url='{self.url[:50] if self.url else ''}...', email_id={self.email_id})>"