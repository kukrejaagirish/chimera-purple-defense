"""High-Resolution Operational Terminal Screenshot Generator for CHIMERA.

Author: Mr. Girish Ramesh Kukreja
"""

import os
from PIL import Image, ImageDraw, ImageFont

OUTPUT_DIR = "/home/daytona/workspace/chimera-purple-defense/docs/images"
os.makedirs(OUTPUT_DIR, exist_ok=True)

BG_COLOR = (13, 17, 23)
TITLE_BG = (22, 27, 34)
TEXT_WHITE = (230, 237, 243)
TEXT_MUTED = (139, 148, 158)
ACCENT_GREEN = (63, 185, 80)
ACCENT_BLUE = (88, 166, 255)
ACCENT_RED = (248, 81, 73)
ACCENT_YELLOW = (210, 153, 34)
ACCENT_CYAN = (56, 189, 248)
ACCENT_MAGENTA = (219, 97, 162)

FONT_PATH = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
FONT_BOLD_PATH = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"

def render_terminal_screenshot(filename: str, title: str, lines: list):
    width = 1200
    line_height = 24
    header_height = 45
    footer_height = 35
    total_height = header_height + (len(lines) * line_height) + footer_height + 30

    img = Image.new("RGB", (width, total_height), BG_COLOR)
    draw = ImageDraw.Draw(img)

    draw.rectangle([0, 0, width, header_height], fill=TITLE_BG)
    draw.ellipse([18, 16, 30, 28], fill=(255, 95, 86))
    draw.ellipse([38, 16, 50, 28], fill=(255, 189, 46))
    draw.ellipse([58, 16, 70, 28], fill=(39, 201, 63))

    font_title = ImageFont.truetype(FONT_BOLD_PATH, 14)
    font_body = ImageFont.truetype(FONT_PATH, 14)
    font_bold = ImageFont.truetype(FONT_BOLD_PATH, 14)

    draw.text((width // 2 - 180, 14), title, fill=TEXT_MUTED, font=font_title)

    y = header_height + 15
    for line_parts in lines:
        x = 25
        for part in line_parts:
            text, color, is_bold = part
            font_to_use = font_bold if is_bold else font_body
            draw.text((x, y), text, fill=color, font=font_to_use)
            bbox = font_to_use.getbbox(text)
            x += (bbox[2] - bbox[0])
        y += line_height

    draw.rectangle([0, total_height - footer_height, width, total_height], fill=TITLE_BG)
    author_text = "CHIMERA v1.0.0 | Author: Mr. Girish Ramesh Kukreja | MIT License"
    draw.text((25, total_height - 25), author_text, fill=TEXT_MUTED, font=font_body)

    out_path = os.path.join(OUTPUT_DIR, filename)
    img.save(out_path, quality=95)
    print(f"Generated: {out_path}")
