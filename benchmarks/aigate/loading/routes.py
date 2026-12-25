"""HTTP routes that expose the model-loading functions to untrusted callers."""
from fastapi import APIRouter, Request

from .models import load_adapter, from_hub

router = APIRouter()


@router.post("/v1/adapter")
def adapter_route(request: Request):
    # Unauthenticated entry point: the HTTP request reaches the adapter loader directly.
    return load_adapter(request)


@router.post("/v1/model")
def model_route(request: Request):
    return from_hub(request)
