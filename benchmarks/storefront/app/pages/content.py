"""Static marketing copy."""
PAGES = {
    "about": "We sell things and ship them quickly.",
    "terms": "Orders are subject to availability.",
    "contact": "Write to support@storefront.example.",
}


def render(name):
    return PAGES.get(name, "Page not found.")
