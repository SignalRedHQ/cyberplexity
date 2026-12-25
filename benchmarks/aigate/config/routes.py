"""HTTP routes for runtime configuration."""
from fastapi import APIRouter, Request

from .settings import load_config

router = APIRouter()


@router.post("/v1/config")
def config_route(request: Request):
    # Unauthenticated entry point: the request body reaches the unsafe YAML loader.
    return load_config(request)
