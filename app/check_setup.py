"""start.bat asks this: are the libraries the app needs installed? (exit code 0 = yes)"""
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path


def number(text):
    return [int(part) for part in text.split(".") if part.isdigit()]


def missing():
    """Names from requirements.in that are not installed, or older than listed there."""
    wanted = Path(__file__).with_name("requirements.in").read_text(encoding="utf-8")
    old = []
    for line in wanted.splitlines():
        if "==" not in line or line.startswith("#"):
            continue
        name, needed = line.strip().split("==")
        try:
            if number(version(name)) < number(needed):
                old.append(name)
        except PackageNotFoundError:
            old.append(name)
    return old


if __name__ == "__main__":
    sys.exit(1 if missing() else 0)
