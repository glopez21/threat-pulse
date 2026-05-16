from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text, func

from app.database import Base


class ExtractedIOC(Base):
    __tablename__ = "extracted_iocs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    article_id = Column(Integer, ForeignKey("news_articles.id"), nullable=True)
    ioc_type = Column(String(50), nullable=False)
    value = Column(String(500), nullable=False)
    context = Column(Text, default="")
    source = Column(String(100), default="")
    severity = Column(String(20), default="medium")
    extracted_at = Column(DateTime, server_default=func.now())
