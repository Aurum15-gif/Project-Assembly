#!/usr/bin/env python3
"""Exercise the formal axiom policy with a deliberately unchecked Lean theorem."""

from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_AXIOMS = ("sorryAx",)


def reject_unchecked_axioms(output: str) -> None:
    found = [name for name in FORBIDDEN_AXIOMS if name in output]
    if found:
        raise ValueError("unchecked proof depends on forbidden axiom(s): " + ", ".join(found))


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="assembly-lean-axiom-fixture-") as directory:
        fixture = Path(directory) / "Unchecked.lean"
        fixture.write_text(
            "import Std\n"
            "theorem unchecked_fixture : True := by\n"
            "  sorry\n"
            "#print axioms unchecked_fixture\n",
            encoding="utf-8",
        )
        result = subprocess.run(
            ["lake", "env", "lean", str(fixture)],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        output = result.stdout + result.stderr
        if result.returncode != 0:
            sys.stderr.write(output)
            print("Lean could not compile the negative axiom fixture.", file=sys.stderr)
            return 1
        if "sorryAx" not in output:
            sys.stderr.write(output)
            print("Lean did not expose sorryAx for the unchecked fixture.", file=sys.stderr)
            return 1
        try:
            reject_unchecked_axioms(output)
        except ValueError as error:
            print(f"Negative axiom fixture rejected as expected: {error}")
            return 0
        print("Axiom policy unexpectedly accepted the unchecked proof.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
