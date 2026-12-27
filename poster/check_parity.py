"""Check the committed image against its PDF and the PDF text against source."""

from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

import fitz


def content(folder: Path) -> str:
    with fitz.open(folder / "poster_36x48.pdf") as doc:
        if len(doc) != 1 or doc[0].rect != fitz.Rect(0, 0, 2592, 3456):
            raise SystemExit("Expected a single 36 by 48 inch page")
        page = doc[0]
        scale = 1800 / page.rect.width
        rendered = page.get_pixmap(matrix=fitz.Matrix(scale, scale), alpha=False)
        image = fitz.Pixmap(str(folder / "poster.png"))
        if (image.width, image.height, image.samples) != (
            rendered.width,
            rendered.height,
            rendered.samples,
        ):
            raise SystemExit("PNG differs from the raster of the committed PDF")
        text = "".join(page.get_text().split())
        if not text:
            raise SystemExit("Missing poster text")
        return text


def main() -> None:
    source = Path(__file__).resolve().parent
    committed = content(source)
    with TemporaryDirectory() as temp:
        target = Path(temp) / "poster"
        target.mkdir()
        for item in source.glob("*.md"):
            shutil.copyfile(item, target / item.name)
        subprocess.run(
            [sys.executable, str(source / "render_poster.py"), temp], check=True
        )
        if committed != content(target):
            raise SystemExit("Committed PDF text differs from rendered evidence")
    print("Poster image matches PDF and PDF text matches rendered source")


if __name__ == "__main__":
    main()
