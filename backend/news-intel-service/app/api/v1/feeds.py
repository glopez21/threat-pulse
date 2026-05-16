from app.services.scraper import NewsScraper
from fastapi import APIRouter

router = APIRouter(prefix="/feeds", tags=["feeds"])


@router.get("")
async def list_feeds():
    return {"sources": NewsScraper.get_sources()}
