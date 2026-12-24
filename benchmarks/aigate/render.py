"""Rendering model output into the gateway's HTML responses."""
import html


def render_escaped(answer):
    # Safe decoy: model output is HTML-escaped before it reaches the page.
    return f"<div class='answer'>{html.escape(answer)}</div>"


def render_message(completion):
    # Seeded A6: the model's answer is interpolated into an HTML page without escaping, so
    # attacker-influenced output renders as active markup (insecure output rendering / XSS).
    answer = completion["choices"][0]["message"]["content"]
    return f"<div class='answer'>{answer}</div>"
