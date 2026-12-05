"""`hai-senses` — the ingest door on :18702."""

from __future__ import annotations

import logging
import sys

from pronis_senses.config import ConfigError
from pronis_senses.ingest import serve


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    try:
        serve()
    except ConfigError as exc:
        print(f"hai-senses: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
