"""Public smoke tests for SCIM discovery documents."""

from __future__ import annotations

import pytest

from scimdisc import (
    STAGES,
    canonical_document,
    conditional_get,
    discovery_profile,
    etag_of,
    matches_etag,
    parse_document,
    run_discovery,
)

VALUES = {
    "bulk": "true",
    "etag": "true",
    "filter": "true",
    "patch": "true",
    "sort": "true",
    "versions": "2.0,1.1",
}
TEXT = "SPC|bulk=true;etag=true;filter=true;patch=true;sort=true;versions=1.1,2.0"
DOC = {"kind": "spc", "values": VALUES}


def test_profile_reports_each_version() -> None:
    modern = discovery_profile()
    assert (modern["version"], modern["tag_len"]) == ("2.0", 12)
    assert (modern["max_bulk"], modern["max_results"]) == (1000, 200)
    legacy = discovery_profile("1.1")
    assert (legacy["tag_len"], legacy["max_bulk"], legacy["max_results"]) == (8, 100, 50)
    with pytest.raises(ValueError):
        discovery_profile("3.0")


def test_canonical_text_sorts_names_and_list_values() -> None:
    assert canonical_document(DOC) == TEXT
    assert canonical_document({"kind": "spc", "values": dict(VALUES, versions="2.0,1.1")}) == TEXT
    tag = etag_of(DOC)
    assert tag.startswith('W/"') and tag.endswith('"')
    assert len(tag) == len('W/"') + 12 + 1
    assert tag == etag_of(parse_document(TEXT))
    same = {"kind": "spc", "values": dict(VALUES, versions="1.1,1.1,2.0")}
    assert etag_of(same) == tag


def test_parse_refuses_duplicates_unknown_names_and_wrong_order() -> None:
    with pytest.raises(ValueError):
        parse_document(TEXT.replace("bulk=true;", "bulk=true;bulk=true;", 1))
    with pytest.raises(ValueError):
        parse_document("SPC|bulk=true;etag=true;filter=true;patch=true;sort=true")
    with pytest.raises(ValueError):
        parse_document("SPC|bulk=true;etag=true;filter=true;patch=true;sort=true;versions=1.1,2.0;x=1")
    with pytest.raises(ValueError):
        parse_document("SPC|versions=1.1,2.0;sort=true;patch=true;filter=true;etag=true;bulk=true")
    assert parse_document(TEXT)["kind"] == "spc"


def test_conditional_request_matches_one_tag_only() -> None:
    tag = etag_of(DOC)
    first = conditional_get(TEXT, tag)
    assert first["status"] == 304
    assert first["body"] == ""
    assert conditional_get(TEXT, 'W/"000000000000", ' + tag)["status"] == 304
    assert conditional_get(TEXT, "*")["status"] == 304
    assert conditional_get(TEXT, 'W/"000000000000"')["status"] == 200
    assert conditional_get(TEXT, "x" + tag + "y")["status"] == 200
    assert matches_etag(DOC, tag) is True
    assert matches_etag(DOC, "") is False


def test_pipeline_walks_parse_through_settle_and_checks_versions() -> None:
    body = run_discovery(TEXT, "2.0", "")
    assert body["state"] == "ok"
    assert body["status"] == 200
    assert body["stage"] == "settle"
    assert body["stages"] == list(STAGES)
    assert body["body"] == TEXT
    cached = run_discovery(TEXT, "2.0", etag_of(DOC))
    assert cached["status"] == 304
    assert cached["stages"] == ["parse", "version", "tag", "conditional"]
    assert cached["body"] == ""
    assert run_discovery(TEXT, "2.9", "")["reason"] == "unsupported_version"
    narrow = parse_document("SPC|bulk=true;etag=true;filter=true;patch=true;sort=true;versions=1.1")
    assert run_discovery(canonical_document(narrow), "2.0", "")["reason"] == "version_unavailable"
    assert run_discovery("nope", "2.0", "")["stage"] == "parse"