"""Multimodal gates and judges for SmartScript Depot.

Exposes the hosted Jev S1 still-image gate (``still_gate``) and the
video-capable judge adapter (``video_judge``) with strict modality separation.
"""

from smartscript_depot.multimodal.still_gate import (
    ALLOWED_MIME_TYPES,
    ALLOWED_PRIMITIVES,
    MAX_STILL_DIM,
    MIN_STILL_DIM,
    ContactStripMeta,
    StillGateClient,
    StillGateResult,
    StillImageMeta,
    StillImageValidationError,
    StillQuestion,
    evaluate_still_gate,
    parse_still_image_header,
    validate_still_image,
)
from smartscript_depot.multimodal.video_judge import (
    ModalityMismatchError,
    ProcessRunnerFn,
    VideoBackendConfigError,
    VideoBackendDescriptor,
    VideoJudgeClient,
    VideoJudgeResult,
    assert_video_capable_backend,
    evaluate_video_judge,
)

__all__ = [
    "ALLOWED_MIME_TYPES",
    "ALLOWED_PRIMITIVES",
    "MAX_STILL_DIM",
    "MIN_STILL_DIM",
    "ContactStripMeta",
    "ModalityMismatchError",
    "ProcessRunnerFn",
    "StillGateClient",
    "StillGateResult",
    "StillImageMeta",
    "StillImageValidationError",
    "StillQuestion",
    "VideoBackendConfigError",
    "VideoBackendDescriptor",
    "VideoJudgeClient",
    "VideoJudgeResult",
    "assert_video_capable_backend",
    "evaluate_still_gate",
    "evaluate_video_judge",
    "parse_still_image_header",
    "validate_still_image",
]
