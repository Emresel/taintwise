import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

from django.conf import settings


def export_pdf(document):
    """Render a document to PDF with pandoc; returns the export's file name."""
    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False) as src:
        src.write(document.body_html)
    name = "doc-%d.pdf" % document.pk
    try:
        subprocess.run(["pandoc", "--sandbox", src.name, "-o", str(Path(settings.EXPORT_DIR) / name)], check=True, timeout=60)
    finally:
        os.unlink(src.name)
    return name


def cache_key(document):
    digest = hashlib.md5(document.body_html.encode(), usedforsecurity=False).hexdigest()
    return "preview:%d:%s" % (document.pk, digest)
