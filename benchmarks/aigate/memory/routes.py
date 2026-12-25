"""HTTP routes for conversation memory."""
from fastapi import APIRouter

from .memory import remember, answer

router = APIRouter()


@router.post("/v1/remember")
def remember_route(request):
    # Attacker's text is stored under their own id but into a store read across tenants.
    remember(request.user_id, request.body)


@router.post("/v1/ask")
def ask_route(request):
    # A different tenant's question recalls across all stored text (cross-tenant poisoning).
    return answer(request.user_id, request.query)
