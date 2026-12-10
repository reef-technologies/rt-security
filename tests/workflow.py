"""Helpers that extract the steps of .github/workflows/advisory.yml for tests."""

from pathlib import Path

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "advisory.yml"
POLICY_MARKER = "POLICY"


def extract_step(name):
    """The `run` script of the step with this name, dedented."""
    lines = WORKFLOW.read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == f"- name: {name}")
    run = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    indent, body = None, []
    for line in lines[run + 1:]:
        if line.strip():
            current = len(line) - len(line.lstrip())
            indent = current if indent is None else indent
            if current < indent:
                break
        body.append(line[indent:] if line.strip() else "")
    return "\n".join(body).rstrip() + "\n"


def extract_policy():
    """The Python program in the policy step's heredoc."""
    lines = WORKFLOW.read_text().splitlines()
    for index, line in enumerate(lines):
        if line.rstrip().endswith(f"<<'{POLICY_MARKER}'"):
            indent = len(line) - len(line.lstrip())
            body = []
            for inner in lines[index + 1:]:
                if inner.strip() == POLICY_MARKER:
                    return "\n".join(body) + "\n"
                body.append(inner[indent:])
    raise AssertionError(f"no <<'{POLICY_MARKER}' heredoc in {WORKFLOW}")
