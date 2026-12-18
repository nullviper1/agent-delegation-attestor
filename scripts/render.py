"""Draw the terminal table directly from one offline demo run."""

import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from attestor.demo import walkthrough
from attestor.report import line


def main() -> None:
    rows = walkthrough()
    font = ImageFont.truetype(sys.argv[1], 24)
    tag = ImageFont.truetype(sys.argv[1], 19)
    width = round(font.getlength("0" * 66)) + 108
    img = Image.new("RGB", (width, 580), "#0d0d0d")
    pen = ImageDraw.Draw(img)
    pen.text((54, 31), "DISPATCH   /   LOCAL SESSION", font=tag, fill="#adadad")
    pen.text((54, 83), "$ delegation demo", font=font, fill="white")
    pen.line((54, 141, width - 54, 141), fill="#444")
    pen.text(
        (54, 163),
        "ID  ACTOR       OPERATION  DECISION          LINKS  WRITES  RISK",
        font=font,
        fill="#aaa",
    )
    for i, receipt in enumerate(rows):
        y = 211 + 42 * i
        if receipt.event.decision in {"withdrawn", "committed"}:
            pen.rectangle((43, y - 5, width - 43, y + 31), fill="#303030")
        pen.text((54, y), line(receipt), font=font, fill="white")
    pen.line((54, 519, width - 54, 519), fill="#444")
    pen.text((54, 539), "LOCAL SQLITE     ED25519     SYNTHETIC SHIPMENTS", font=tag, fill="#ccc")
    img.save(Path("docs") / "session.png")


if __name__ == "__main__":
    main()
