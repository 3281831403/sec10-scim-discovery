"""Public interface for the sec10-scim-discovery exercise."""

from .discovery import (
    DEFAULT_VERSION,
    ERROR,
    KINDS,
    LISTY,
    STAGES,
    TAG_LEN,
    VERSIONS,
    canonical_document,
    conditional_get,
    discovery_profile,
    etag_of,
    matches_etag,
    parse_document,
    run_discovery,
)

__all__ = [
    "DEFAULT_VERSION",
    "ERROR",
    "KINDS",
    "LISTY",
    "STAGES",
    "TAG_LEN",
    "VERSIONS",
    "canonical_document",
    "conditional_get",
    "discovery_profile",
    "etag_of",
    "matches_etag",
    "parse_document",
    "run_discovery",
]