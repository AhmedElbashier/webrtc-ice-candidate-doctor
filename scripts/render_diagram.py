"""Three networks, three ICE outcomes. usage: python3 scripts/render_diagram.py docs/ice-paths.png
Illustration of the synthetic samples 01, 02 and 03, not a measurement."""
import sys
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

out = sys.argv[1]
fig, ax = plt.subplots(figsize=(13, 7.8), dpi=110)
ax.set_xlim(0, 100); ax.set_ylim(-8, 72); ax.axis('off')
GREEN, RED, GREY, BLUE, AMBER = '#2e8b57', '#c62828', '#666', '#1f5fa8', '#b8860b'
MONO = 'DejaVu Sans Mono'

def box(x, y, w, h, text, color='#eef2f7', edge='#5b6b80', fs=9.5, weight='normal'):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle='round,pad=0.4,rounding_size=1.2', fc=color, ec=edge, lw=1.3))
    ax.text(x + w / 2, y + h / 2, text, ha='center', va='center', fontsize=fs, family=MONO, weight=weight)

def arrow(x0, y0, x1, y1, color, label=None, dy=1.4, style='-|>', ls='-'):
    ax.annotate('', xy=(x1, y1), xytext=(x0, y0), arrowprops=dict(arrowstyle=style, color=color, lw=2.2, ls=ls, mutation_scale=15))
    if label: ax.text((x0 + x1) / 2, (y0 + y1) / 2 + dy, label, ha='center', fontsize=8.8, color=color, family=MONO)

def lane(y, title, nat, direct_ok, direct_label, turn_label, turn_color, verdict, vcolor):
    ax.text(1, y + 13.2, title, fontsize=12, weight='bold')
    box(1, y + 3, 13, 7, 'browser\nhost cand.', fs=9)
    box(20, y + 3, 15, 7, nat, color='#fff6e5', edge=AMBER, fs=8.8)
    box(80, y + 3, 13, 7, 'peer\n203.0.113.80', fs=9)
    box(46, y - 2.5, 20, 5.5, 'TURN 198.51.100.20', color='#e8f0fb', edge=BLUE, fs=8.6)
    arrow(14.5, y + 6.5, 19.5, y + 6.5, GREY)
    arrow(35.5, y + 7.8, 79.5, y + 7.8, GREEN if direct_ok else RED, direct_label, dy=1.0, ls='-' if direct_ok else (0, (4, 2)))
    arrow(35.5, y + 4.5, 45.5, y + 1.5, turn_color, None)
    ax.text(56, y - 3.6, turn_label, ha='center', va='top', fontsize=8.6, color=turn_color, family=MONO)
    arrow(66.5, y + 1.5, 79.5, y + 4.5, turn_color if turn_color != RED else GREY, None, ls=(0, (2, 2)))
    ax.text(99, y + 13.2, verdict, ha='right', fontsize=10.5, weight='bold', color=vcolor)

lane(52, 'Office Wi-Fi (sample 01)', 'NAT\n192.168.1.23 ->\n203.0.113.10', True,
     'srflx path: checks 6 sent / 6 answered', 'relay ready: UDP 3478 + TLS 443', GREEN, 'host<->srflx succeeded', GREEN)
lane(28, '4G / CGNAT, STUN only (sample 02)', 'carrier NAT\n100.72.14.9 ->\n198.51.100.41', False,
     'srflx path: 18 checks sent / 0 answered', 'no TURN URL configured: no relay', RED, 'ICE failed', RED)
lane(4, 'Hotel / corporate, UDP blocked (sample 03)', 'firewall\nTCP 80/443 only', False,
     'UDP checks: 14 sent / 0 answered', 'turn:...:3478 udp -> 701 (no answer);\nfix: add turns:...:443 (TLS over TCP)', RED, 'ICE failed', RED)
ax.text(50, 70.4, 'Same app, same code. What decides the call is which candidate pair can get a STUN response back.', ha='center', fontsize=12.2, weight='bold')
ax.text(50, -7.5, 'Synthetic samples from webrtc-ice-candidate-doctor. RFC 1918 / RFC 6598 / RFC 5737 addresses. Not a measurement.', ha='center', fontsize=8.8, color='#555')
plt.tight_layout(); plt.savefig(out, facecolor='white'); print(out)
