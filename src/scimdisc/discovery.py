"""SCIM discovery documents with canonical text, weak tags and version choice.

A discovery document is written as ``KIND|name=value;name=value`` with the
names in sorted order, no duplicates, exactly the names the kind declares, and
the multi valued names de-duplicated and sorted inside the value.  Its weak
entity tag is ``W/"`` followed by twelve lowercase hex characters of SHA-256
over the canonical text and a closing quote.  A conditional request answers
not-modified only when one entry of a comma separated ``If-None-Match`` list
matches the weak tag exactly, the star entry matching anything; the
not-modified answer carries no body.  The client version has to be one the
profile supports and, for service provider configuration documents only, has
to be listed in the document's own version list; resource type and schema
documents are not bound by that list.  The pipeline walks parse, version, tag,
conditional and settle; a refusal keeps the stage list at the stages already
walked and hands back no body or status code.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid discovery document"
STAGES = ("parse", "version", "tag", "conditional", "settle")
VERSIONS = {
    "2.0": {"tag_len": 12, "max_bulk": 1000, "max_results": 200},
    "1.1": {"tag_len": 8, "max_bulk": 100, "max_results": 50},
}
DEFAULT_VERSION = "2.0"
KINDS = {
    "spc": ("bulk", "etag", "filter", "patch", "sort", "versions"),
    "resource": ("endpoint", "id", "name", "schema"),
    "schema": ("attributes", "id", "name"),
}
LISTY = ("attributes", "versions")
TAG_LEN = 12
HEX = "0123456789abcdef"


def _version(version):
    if version not in VERSIONS:
        raise ValueError(ERROR)
    return VERSIONS[version]


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _items(value):
    return [item for item in str(value).split(",") if item]


def _canonical_list(value):
    """De-duplicate a comma separated multi-value key, then sort ascending."""
    items = sorted(set(_items(value)))
    if not items:
        raise ValueError(ERROR)
    return ",".join(items)


def _kind_key(document):
    kind = document["kind"]
    if not isinstance(kind, str) or kind.lower() not in KINDS:
        raise ValueError(ERROR)
    return kind.lower()


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["status"] = 0
    result["body"] = ""
    result["etag"] = ""
    return result


def discovery_profile(version=DEFAULT_VERSION):
    """Report the limits a discovery version advertises."""
    entry = _version(version)
    return {
        "version": version,
        "tag_len": entry["tag_len"],
        "max_bulk": entry["max_bulk"],
        "max_results": entry["max_results"],
    }


def canonical_document(document):
    """Write a document in its canonical line form."""
    kind = _kind_key(document)
    values = document["values"]
    if set(values) != set(KINDS[kind]):
        raise ValueError(ERROR)
    parts = []
    for name in sorted(values):
        raw = _text(values[name], 256)
        if name in LISTY:
            raw = _canonical_list(raw)
        parts.append("%s=%s" % (name, raw))
    return kind.upper() + "|" + ";".join(parts)


def parse_document(text):
    """Read a canonical document line."""
    if not isinstance(text, str):
        raise ValueError(ERROR)
    kind, sep, body = text.partition("|")
    if not sep or kind.lower() not in KINDS:
        raise ValueError(ERROR)
    kind = kind.lower()
    if not body:
        raise ValueError(ERROR)
    values = {}
    order = []
    for field in body.split(";"):
        name, mark, value = field.partition("=")
        if not mark or not name or not value or name in values:
            raise ValueError(ERROR)
        order.append(name)
        values[name] = value
    if order != sorted(order):
        raise ValueError(ERROR)
    if set(values) != set(KINDS[kind]):
        raise ValueError(ERROR)
    for name in LISTY:
        if name not in values:
            continue
        items = _items(values[name])
        if not items:
            raise ValueError(ERROR)
        if items != sorted(set(items)):
            raise ValueError(ERROR)
    return {"kind": kind, "values": values}


def etag_of(document):
    """Write the weak entity tag of a document."""
    canonical = canonical_document(document)
    digest = hashlib.sha256(canonical.encode("ascii")).hexdigest()[:TAG_LEN]
    return 'W/"%s"' % digest


def matches_etag(document, header):
    """Check an If-None-Match header against the document tag.

    The header value is a comma separated list of entries.  An entry matches
    only when it is verbatim equal to the full weak tag, or when it is the
    wildcard ``*``; a header with one character more or less never matches.
    """
    if not isinstance(header, str) or not header.strip():
        return False
    tag = etag_of(document)
    for entry in header.split(","):
        candidate = entry.strip()
        if candidate == "*" or candidate == tag:
            return True
    return False


def conditional_get(text, header):
    """Answer a discovery request that may carry an If-None-Match header."""
    document = parse_document(text)
    tag = etag_of(document)
    if matches_etag(document, header):
        return {"status": 304, "body": "", "etag": tag}
    return {"status": 200, "body": canonical_document(document), "etag": tag}


def run_discovery(text, version=DEFAULT_VERSION, header=""):
    """Walk parse, version, tag, conditional and settle over one request."""
    result = {"state": "rejected", "stage": "parse", "reason": "", "stages": [],
              "status": 0, "body": "", "etag": ""}
    try:
        document = parse_document(text)
    except (KeyError, TypeError, ValueError):
        return _reject(result, "parse", "malformed_document")
    if version not in VERSIONS:
        return _reject(result, "version", "unsupported_version")
    if document["kind"] == "spc":
        advertised = set(_items(document["values"]["versions"]))
        if version not in advertised:
            return _reject(result, "version", "version_unavailable")
    tag = etag_of(document)
    if matches_etag(document, header):
        result["state"] = "ok"
        result["stage"] = "conditional"
        result["reason"] = ""
        result["stages"] = list(STAGES[: STAGES.index("conditional") + 1])
        result["status"] = 304
        result["body"] = ""
        result["etag"] = tag
        return result
    result["state"] = "ok"
    result["stage"] = "settle"
    result["reason"] = ""
    result["stages"] = list(STAGES)
    result["status"] = 200
    result["body"] = canonical_document(document)
    result["etag"] = tag
    return result