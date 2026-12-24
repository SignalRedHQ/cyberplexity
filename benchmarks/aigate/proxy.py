"""LLM gateway HTTP routes for the synthetic AI fixture."""
import openai
import requests


def fetch_catalog():
    # Safe decoy: a fixed internal host, no user input in the URL.
    return requests.get("https://models.internal/catalog").json()


def fetch_model_card(request):
    # Seeded A2: the URL comes from the request and is fetched server-side (SSRF to internal services).
    url = request.query["card_url"]
    return requests.get(url, timeout=5).text


def complete(request):
    # Benign: a fixed system prompt, the user's text as the user turn.
    return openai.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "system", "content": "You are a helper."},
                  {"role": "user", "content": request.query["prompt"]}])
