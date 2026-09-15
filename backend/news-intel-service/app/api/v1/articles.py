from app.database import get_db
from app.models.article import Article
from app.models.cve_mention import CVEMention
from app.models.extracted_ioc import ExtractedIOC
from app.schemas.articles import ArticleCreate, ArticleResponse, ArticleSummary
from app.services.extractor import IOCCVEExtractor
from app.services.scraper import NewsScraper
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter(prefix="/articles", tags=["articles"])


@router.get("", response_model=list[ArticleSummary])
async def list_articles(
    source: str = Query(default=""),
    limit: int = Query(default=50, le=200),
    db: AsyncSession = Depends(get_db),
):
    query = select(Article).order_by(Article.published_at.desc().nullslast()).limit(limit)
    if source:
        query = query.where(Article.source == source)
    result = await db.execute(query)
    return result.scalars().all()


@router.post("", response_model=ArticleResponse, status_code=status.HTTP_201_CREATED)
async def create_article(data: ArticleCreate, db: AsyncSession = Depends(get_db)):
    extracted = IOCCVEExtractor.extract_all(data.content)
    article = Article(**data.model_dump())
    db.add(article)
    await db.commit()
    await db.refresh(article)

    for ioc in extracted["iocs"]:
        db.add(ExtractedIOC(article_id=article.id, source=article.source, **ioc))
    for cve_id in extracted["cves"]:
        db.add(CVEMention(article_id=article.id, cve_id=cve_id, source="extracted"))
    await db.commit()

    return article


@router.get("/recent", response_model=list[ArticleSummary])
async def recent_articles(db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Article).order_by(Article.published_at.desc().nullslast()).limit(20)
    )
    articles = result.scalars().all()
    if not articles:
        for seed in NewsScraper.get_seed_articles():
            article = Article(**seed)
            db.add(article)
        await db.commit()
        result = await db.execute(
            select(Article).order_by(Article.published_at.desc().nullslast()).limit(20)
        )
        articles = result.scalars().all()
    return articles


@router.get("/{article_id}", response_model=ArticleResponse)
async def get_article(article_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Article).where(Article.id == article_id))
    article = result.scalar_one_or_none()
    if not article:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Article not found")
    return article
