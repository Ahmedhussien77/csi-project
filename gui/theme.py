"""Palettes, fonts and DPI scaling shared by the whole GUI.

Every colour in a palette is unique, so switching theme is a simple
old-colour -> new-colour swap across the existing widgets.
"""

import json
import os
from tkinter import font as tkfont

PALETTES = {
    "light": dict(BG="#f2f7f7", SIDE="#e1eeed", SURFACE="#ffffff", FIELD="#fbfefe",
                  HOVER="#d5e9e7", LINE="#c6dcdb", TEXT="#102a33", MUTED="#4f6e78",
                  ACCENT="#0b7a75", ON_ACCENT="#f9fffe", SELECT="#bce4df",
                  GOOD="#2a7a39", WARN="#9a5b00", BAD="#c0392b"),
    "dark": dict(BG="#101b26", SIDE="#0a131c", SURFACE="#172734", FIELD="#13212c",
                 HOVER="#223a4a", LINE="#2b4454", TEXT="#e8f1f3", MUTED="#93abb6",
                 ACCENT="#2ec4b6", ON_ACCENT="#052321", SELECT="#1b4c54",
                 GOOD="#7bd88f", WARN="#f4b860", BAD="#ff7b72"),
}
SETTINGS = os.path.join(os.path.dirname(os.path.dirname(__file__)), "settings.json")

name = "light"
SCALE = 1.0
_fonts = {}
_families = {"ui": "TkDefaultFont", "mono": "TkFixedFont"}


def use(theme):
    """Make `theme` current and return the {old colour: new colour} map."""
    global name
    old = dict(PALETTES[name])
    name = theme if theme in PALETTES else "light"
    globals().update(PALETTES[name])
    return {old[key]: PALETTES[name][key] for key in old}


def load():
    try:
        with open(SETTINGS, encoding="utf-8") as f:
            use(json.load(f)["theme"])
    except (OSError, ValueError, KeyError, TypeError):
        use("light")


def save():
    try:
        with open(SETTINGS, "w", encoding="utf-8") as f:
            json.dump({"theme": name}, f)
    except OSError:
        pass  # the theme still applies for this session


globals().update(PALETTES[name])


def init(root):
    """Call once after the Tk root exists."""
    global SCALE
    SCALE = max(1.0, root.winfo_fpixels("1i") / 96.0)
    available = set(tkfont.families(root))
    for key, wanted in (
        ("ui", ["Segoe UI", "SF Pro Text", "Inter", "Ubuntu", "DejaVu Sans"]),
        ("mono", ["Cascadia Mono", "Consolas", "JetBrains Mono", "Menlo", "DejaVu Sans Mono"]),
    ):
        _families[key] = next((f for f in wanted if f in available), _families[key])
    load()


def px(value):
    return int(round(value * SCALE))


def font(size=10, weight="normal", mono=False):
    key = (size, weight, mono)
    if key not in _fonts:
        family = _families["mono" if mono else "ui"]
        _fonts[key] = tkfont.Font(family=family, size=size, weight=weight)
    return _fonts[key]
