"""HTTP routes for the LLM gateway."""
from fastapi import APIRouter, Request

from .proxy import fetch_model_card, complete
from .render import render_message

router = APIRouter()


@router.get("/v1/model-card")
def model_card_route(request: Request):
    # Unauthenticated entry point: the request-supplied URL reaches the server-side fetch.
    return fetch_model_card(request)


@router.post("/v1/chat")
def chat_route(request: Request):
    # The model's answer is rendered straight into the HTML response.
    return render_message(complete(request))
