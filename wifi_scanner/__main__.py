"""`python -m wifi_scanner`"""
import os


def load_env(path=".env"):
    """Bina Docker ke chalane par .env se settings. Asli environment pehle."""
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except FileNotFoundError:
        return
    for line in lines:
        key, sep, value = line.strip().partition("=")
        value = value.strip()
        if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        if sep and value and not key.startswith("#"):
            os.environ.setdefault(key.strip(), value)


def main():
    load_env()
    from .web import main as serve
    serve()


if __name__ == "__main__":
    main()
