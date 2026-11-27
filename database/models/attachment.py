from sqlalchemy import Column, Integer, String, Text, DateTime, JSON, ForeignKey, Boolean, LargeBinary
from sqlalchemy.orm import relationship
from datetime import datetime
from database.connection import Base


class Attachment(Base):
    __tablename__ = "attachments"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id", ondelete="CASCADE"))
    filename = Column(String(255))
    content_type = Column(String(255))
    size_bytes = Column(Integer)
    download_url = Column(Text)
    data_base64 = Column(Text, nullable=True)  # Stocke le contenu en base64 pour les petits fichiers
    file_path = Column(String(500), nullable=True)  # Stocke le chemin du fichier pour les grands fichiers
    content_id = Column(String(255), nullable=True)  # CID pour les pièces jointes intégrées (inline)
    is_inline = Column(Boolean, default=False)  # Pièce jointe intégrée dans le HTML
    is_downloaded = Column(Boolean, default=False)
    download_error = Column(Text, nullable=True)
    local_path = Column(String(500), nullable=True)
    scanned = Column(Boolean, default=False)
    scan_result = Column(Text, nullable=True)
    malicious = Column(Boolean, default=False)
    summary_concise = Column(Text, nullable=True)
    summary_detailed = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    downloaded_at = Column(DateTime, nullable=True)

    # Relationship
    email = relationship("Email", back_populates="attachments")

    def __repr__(self):
        return f"<Attachment(id={self.id}, filename='{self.filename}', email_id={self.email_id})>"