"""Render real ANSI CLI output into a terminal-style PNG.
usage: node src/cli.ts samples/02-4g-cgnat-no-turn.getstats.json --color > out.ansi
       python3 scripts/render_terminal.py out.ansi docs/terminal-02.png "$ node src/cli.ts samples/02-4g-cgnat-no-turn.getstats.json"
"""
import re, sys, textwrap
from PIL import Image, ImageDraw, ImageFont

src, dst, cmd = sys.argv[1], sys.argv[2], sys.argv[3]
FONT = '/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf'
BOLD = '/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf'
size, width_cols = 17, 118
font, bold = ImageFont.truetype(FONT, size), ImageFont.truetype(BOLD, size)
COLORS = {'31': (255, 95, 95), '33': (240, 200, 80), '36': (100, 200, 230), '32': (120, 220, 120)}
FG, BG = (220, 223, 228), (24, 26, 33)

def segments(line):
    """Yield (text, color, is_bold)."""
    color, b = FG, False
    for part in re.split(r'(\x1b\[[0-9;]*m)', line):
        m = re.fullmatch(r'\x1b\[([0-9;]*)m', part)
        if m:
            codes = m.group(1).split(';')
            if codes == ['0'] or codes == ['']: color, b = FG, False
            for c in codes:
                if c == '1': b = True
                if c in COLORS: color = COLORS[c]
        elif part:
            yield part, color, b

# wrap long lines (keeping ANSI codes intact by wrapping on the plain text of each segment list)
rows = [[(cmd, (150, 160, 175), False)]]
for raw in open(src).read().rstrip('\n').split('\n'):
    segs = list(segments(raw))
    plain = ''.join(s for s, _, _ in segs)
    if len(plain) <= width_cols:
        rows.append(segs); continue
    lead = len(plain) - len(plain.lstrip())
    indent = lead + (31 if plain.lstrip()[:5] in ('ERROR', 'WARN ', 'INFO ', 'OK   ') else 3)
    pieces = textwrap.wrap(plain, width_cols, subsequent_indent=' ' * indent, break_on_hyphens=False)
    # colour: first piece keeps the original segments up to its length, rest default
    pos, first = 0, []
    for s, c, b in segs:
        if pos >= len(pieces[0]): break
        take = s[: len(pieces[0]) - pos]; first.append((take, c, b)); pos += len(take)
    rows.append(first)
    rows.extend([[(p, FG, False)] for p in pieces[1:]])

cw = font.getlength('M'); lh = int(size * 1.45); pad = 22; bar = 34
W = int(pad * 2 + cw * width_cols); H = bar + pad * 2 + lh * len(rows)
img = Image.new('RGB', (W, H), BG); d = ImageDraw.Draw(img)
d.rectangle([0, 0, W, bar], fill=(40, 43, 54))
for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
    d.ellipse([14 + i * 22, 11, 26 + i * 22, 23], fill=c)
d.text((W // 2 - 190, 9), 'webrtc-ice-candidate-doctor (synthetic sample)', font=font, fill=(160, 165, 175))
y = bar + pad
for segs in rows:
    col = 0
    for s, c, b in segs:
        for ch in s:  # draw on a fixed character grid so wrapped lines align exactly
            if ch != ' ':
                d.text((pad + cw * col, y), ch, font=bold if b else font, fill=c)
            col += 1
    y += lh
img.save(dst)
print(dst, img.size)
