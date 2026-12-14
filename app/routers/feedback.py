"""Error-report loop: users flag wrong verdicts, admins review, approved reports become training data."""
from fastapi import APIRouter, Query

from app import config
from app.deps import Admin, Lang, User, limited
from app.schemas import FeedbackIn, FeedbackPreviewIn, FeedbackReviewIn
from app.services import feedback as fb

router = APIRouter(prefix="/api", tags=["feedback"])


@router.post("/feedback/preview", dependencies=[limited("feedback", config.RATE_FEEDBACK)])
def feedback_preview(p: FeedbackPreviewIn, user: User):
    """Show exactly what would be shared (nothing is stored)."""
    return fb.preview(p.text)


@router.post("/feedback", status_code=201, dependencies=[limited("feedback", config.RATE_FEEDBACK)])
def feedback_submit(p: FeedbackIn, user: User, lang: Lang):
    return fb.submit(user["id"], p.text, p.user_label, p.consent)


@router.get("/feedback")
def feedback_mine(user: User):
    return fb.mine(user["id"])


@router.get("/admin/feedback")
def admin_feedback(admin: Admin, status: str = Query(default="pending", pattern="^(pending|approved|rejected)$")):
    return {"stats": fb.stats(), "items": fb.pending(status)}


@router.post("/admin/feedback/{report_id}/review")
def admin_feedback_review(report_id: int, p: FeedbackReviewIn, admin: Admin):
    return fb.review(report_id, admin["id"], p.decision, p.note)
