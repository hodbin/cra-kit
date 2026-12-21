import importlib.util
from pathlib import Path

ROOT = Path(__file__).parents[1]


def test_review_document_is_up_to_date():
    spec = importlib.util.spec_from_file_location(
        "review", ROOT / "tools" / "questionnaire_review.py"
    )
    review = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(review)
    committed = (ROOT / "docs" / "questionnaire-review.md").read_text(encoding="utf-8")
    assert committed == review.render(), "run: python3 tools/questionnaire_review.py"
