# Pillow: миниатюры JPEG/PNG/WebP; WeasyPrint: HTML в PDF (Pango, HarfBuzz, fontconfig).
import io
from PIL import Image, ImageDraw
img = Image.new("RGB", (2000, 1500), "white"); ImageDraw.Draw(img).ellipse((100, 100, 1900, 1400), fill="teal")
src = io.BytesIO(); img.save(src, "JPEG", quality=90)
im = Image.open(io.BytesIO(src.getvalue())); im.thumbnail((320, 320))
for fmt in ("JPEG", "PNG", "WEBP"):
    out = io.BytesIO(); im.save(out, fmt); print(fmt, out.tell())
from weasyprint import HTML
pdf = HTML(string="<h1>Счёт №1</h1><p>WS-OS</p><table><tr><td>a</td><td>1</td></tr></table>").write_pdf()
print("pdf", len(pdf))
