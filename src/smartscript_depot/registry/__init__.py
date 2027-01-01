"""Federated multi-org registry utilities for SmartScript-Depot."""

from smartscript_depot.registry.federated_namespace_resolver import (
    FederatedNamespaceError,
    FederatedNamespaceResolver,
    FederatedPackNotFoundError,
    InvalidDepotUriError,
    NamespaceShadowingError,
    OrgNotAllowedError,
    PackRecord,
    ParsedDepotUri,
    ResolvedPack,
    SemVerConflictError,
    matches_constraints,
    parse_depot_uri,
    parse_semver_constraint,
)

__all__ = [
    "FederatedNamespaceError",
    "FederatedNamespaceResolver",
    "FederatedPackNotFoundError",
    "InvalidDepotUriError",
    "NamespaceShadowingError",
    "OrgNotAllowedError",
    "PackRecord",
    "ParsedDepotUri",
    "ResolvedPack",
    "SemVerConflictError",
    "matches_constraints",
    "parse_depot_uri",
    "parse_semver_constraint",
]
