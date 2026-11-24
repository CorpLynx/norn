"""Path map (NetBrain-style) rendering of trace results.

Input is always the JSON form of a trace (`TraceResult.to_dict()`), so saved traces render the
same way as live ones.
"""

from norn.viz.html import render_html
from norn.viz.model import build_map
from norn.viz.svg import render_svg

__all__ = ["build_map", "render_html", "render_svg"]
