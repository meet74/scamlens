"""Read one PDF in a throwaway process with hard resource limits.

    python -m scamguard.pdf_worker [max_chars] < file.pdf   ->   {"text": "...", "qr": [...]} on stdout

Started by scamguard.images.pdf_inspect. The memory and CPU ceilings are set
before PDFium and OpenCV are even imported, so a PDF that tries to inflate a
huge stream, or loop for ever, kills this process and nothing else. Nothing is
logged and nothing is written to disk.
"""

from __future__ import annotations

import json
import sys

MEMORY_LIMIT = 1024 * 1024 * 1024  # 1 GB of heap
CPU_SECONDS = 15


def _limit_resources() -> None:
    try:
        import resource
    except ImportError:  # not POSIX
        return
    for name, value in (("RLIMIT_DATA", MEMORY_LIMIT), ("RLIMIT_CPU", CPU_SECONDS), ("RLIMIT_CORE", 0),
                        ("RLIMIT_FSIZE", 1024 * 1024)):
        try:
            limit = getattr(resource, name)
            soft, hard = resource.getrlimit(limit)
            new = value if hard == resource.RLIM_INFINITY else min(value, hard)
            resource.setrlimit(limit, (new, new))
        except (ValueError, OSError, AttributeError):
            pass


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    try:
        max_chars = max(1, min(int(argv[0]), 20000)) if argv else 6000
    except ValueError:
        max_chars = 6000
    _limit_resources()
    from .images import MAX_PDF_BYTES, _pdf_qr_codes_inprocess, _pdf_text_inprocess

    data = sys.stdin.buffer.read(MAX_PDF_BYTES + 1)
    if not data or len(data) > MAX_PDF_BYTES:
        return 2
    result = {"text": _pdf_text_inprocess(data, max_chars), "qr": _pdf_qr_codes_inprocess(data)}
    sys.stdout.write(json.dumps(result, ensure_ascii=False))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
