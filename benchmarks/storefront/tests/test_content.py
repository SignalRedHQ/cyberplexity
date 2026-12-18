from app.pages.content import render


def test_about():
    assert "ship" in render("about")
