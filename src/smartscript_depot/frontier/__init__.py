from __future__ import annotations

from .visualize import render_ascii_tree, render_html_report, render_mermaid

__all__ = [
    "render_ascii_tree",
    "render_html_report",
    "render_mermaid",
]

try:
    from .speculative import (
        Race as Race,
        Speculate as Speculate,
        TournamentReceiptV1 as TournamentReceiptV1,
    )
except ImportError:
    pass
else:
    __all__.extend(
        [
            "Race",
            "Speculate",
            "TournamentReceiptV1",
        ]
    )

try:
    from .distill import (
        DistilledMotif as DistilledMotif,
        TraceEventV1 as TraceEventV1,
        compile_motif_to_manifest as compile_motif_to_manifest,
        mine_repeated_motifs as mine_repeated_motifs,
    )
except ImportError:
    pass
else:
    __all__.extend(
        [
            "DistilledMotif",
            "TraceEventV1",
            "compile_motif_to_manifest",
            "mine_repeated_motifs",
        ]
    )
