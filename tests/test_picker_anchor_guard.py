"""Static guard: every file picker names its completion anchor explicitly.

The combipow (menu 19), rule-analyzer (menu 25), and table-attack (menu 29)
bugs were all the same shape -- a path prompt that did not say where Tab
should complete, so it silently fell back to the current directory. The fix
made ``base_dir`` a required argument of ``select_file_with_autocomplete`` and
of ``path_completion``/``make_path_completer``. This test walks the source and
fails if any call omits it, so a new picker cannot regress the whole class even
if the signature is later loosened.
"""

from __future__ import annotations

import ast
import pathlib

PACKAGE = pathlib.Path(__file__).resolve().parents[1] / "hate_crack"

# call name -> name of the argument that must be present (keyword, or the
# first positional for the single-arg helpers).
ANCHORED = {
    "select_file_with_autocomplete": ("base_dir", None),
    "path_completion": (None, 0),  # base_dir is the first positional
    "make_path_completer": (None, 0),
}


def _call_name(node: ast.Call) -> str | None:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _iter_calls():
    for path in sorted(PACKAGE.rglob("*.py")):
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = _call_name(node)
                if name in ANCHORED:
                    yield path, node, name


def test_every_picker_call_names_its_anchor():
    offenders = []
    for path, node, name in _iter_calls():
        kw_name, pos_index = ANCHORED[name]
        has_anchor = False
        if kw_name is not None:
            has_anchor = any(k.arg == kw_name for k in node.keywords)
        if pos_index is not None:
            has_anchor = has_anchor or len(node.args) > pos_index
            # a ** splat could also carry it; accept that conservatively
            has_anchor = has_anchor or any(k.arg is None for k in node.keywords)
        if not has_anchor:
            offenders.append(f"{path.name}:{node.lineno} {name}()")
    assert not offenders, "picker call(s) missing an explicit anchor:\n" + "\n".join(
        offenders
    )


def test_the_definitions_make_the_anchor_required():
    """The signatures themselves must not reintroduce a default for the anchor."""
    import inspect

    from hate_crack.cli import make_path_completer, path_completion
    from hate_crack.main import select_file_with_autocomplete

    base = inspect.signature(select_file_with_autocomplete).parameters["base_dir"]
    assert base.default is inspect.Parameter.empty
    assert base.kind is inspect.Parameter.KEYWORD_ONLY

    for fn in (make_path_completer, path_completion):
        p = inspect.signature(fn).parameters["base_dir"]
        assert p.default is inspect.Parameter.empty, fn.__name__
