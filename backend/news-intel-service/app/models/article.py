from sqlalchemy import JSON, Column, DateTime, Integer, String, Text, func

from app.database import Base


class Article(Base):
    __tablename__ = "news_articles"

    id = Column(Integer, primary_key=True, autoincrement=True)
    title = Column(String(500), nullable=False)
    url = Column(String(1000), unique=True, nullable=False)
    source = Column(String(100), nullable=False)
    author = Column(String(200), default="")
    published_at = Column(DateTime, nullable=True)
    fetched_at = Column(DateTime, server_default=func.now())
    content = Column(Text, default="")
    summary = Column(Text, default="")
    sentiment = Column(String(20), default="neutral")
    tags = Column(JSON, default=list)
    entities = Column(JSON, default=dict)
