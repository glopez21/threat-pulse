from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, String, Text, func

from app.database import Base


class CVEMention(Base):
    __tablename__ = "cve_mentions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    article_id = Column(Integer, ForeignKey("news_articles.id"), nullable=True)
    cve_id = Column(String(20), nullable=False)
    severity = Column(String(20), default="medium")
    cvss_score = Column(Float, nullable=True)
    description = Column(Text, default="")
    affected_products = Column(Text, default="")
    mentioned_at = Column(DateTime, server_default=func.now())
