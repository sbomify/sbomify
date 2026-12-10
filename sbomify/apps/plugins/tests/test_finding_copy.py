"""Finding text is copy: people read it on the assessment pages.

The copy rule bars an em or an en dash as punctuation. Finding titles,
descriptions and messages are built from string literals all over the
builtins, so the guard reads every literal outside a docstring rather than a
list of fields someone has to keep. A log line can do without a dash as well.
"""

import ast
from pathlib import Path

import pytest

BUILTINS = Path(__file__).resolve().parents[1] / "builtins"
DASHES = ("—", "–")


def _docstrings(tree: ast.AST) -> set[int]:
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                found.add(id(first.value))
    return found


@pytest.mark.parametrize("path", sorted(BUILTINS.glob("*.py")), ids=lambda path: path.name)
def test_finding_text_uses_no_dash_as_punctuation(path: Path) -> None:
    tree = ast.parse(path.read_text())
    docstrings = _docstrings(tree)
    offenders = [
        f"line {node.lineno}: {node.value!r}"
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in docstrings
        and any(dash in node.value for dash in DASHES)
    ]
    assert not offenders, "\n".join(offenders)
