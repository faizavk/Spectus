from fastapi import APIRouter
from services.database import get_community_feed, get_scam_stats, upvote_community_report
from services.graph_service import get_graph_data, get_scam_family_summary

router = APIRouter()

@router.get("/feed")
def community_feed(limit: int = 50):
    feed = get_community_feed(limit)
    return {"feed": feed, "count": len(feed)}

@router.get("/stats")
def scam_stats():
    stats = get_scam_stats()
    return {**stats, "family_summary": get_scam_family_summary()}

@router.get("/graph")
def scam_graph():
    return get_graph_data()

@router.post("/upvote/{report_id}")
def upvote_report(report_id: int):
    upvote_community_report(report_id)
    return {"success": True}
