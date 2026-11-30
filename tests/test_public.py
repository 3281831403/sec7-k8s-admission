"""Public smoke tests for the admission pipeline."""

from __future__ import annotations

from k8sadm import (
    advance,
    canonical_labels,
    evaluate_policy,
    new_context,
    parse_review,
)


def _review(kind="Deployment", namespace="team-a", labels=None):
    return {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "u-1",
            "operation": "CREATE",
            "kind": {"group": "apps", "version": "v1", "kind": kind},
            "namespace": namespace,
            "name": "web",
            "object": {
                "metadata": {"name": "web", "namespace": namespace, "labels": labels or {}},
                "spec": {"replicas": 1},
            },
            "userInfo": {"username": "alice", "groups": ["dev"]},
        },
    }


def test_public_review_kind_is_matched_exactly() -> None:
    raw = _review()
    assert parse_review(raw) is not None
    raw["kind"] = "AdmissionReviewV2"
    assert parse_review(raw) is None


def test_public_label_keys_are_folded() -> None:
    assert canonical_labels({" App ": "web"}) == {"app": "web"}


def test_public_duplicate_label_keys_keep_the_last_value() -> None:
    assert canonical_labels({"app": "one", "app ": "two"}) == {"app": "two"}


def test_public_unmatched_review_is_denied() -> None:
    review = parse_review(_review())
    decision = evaluate_policy({"rules": []}, review)
    assert decision["allowed"] is False
    assert decision["reason"] == "no matching rule"


def test_public_stage_cannot_be_skipped() -> None:
    ctx = new_context()
    assert advance(ctx, "decided", {"allowed": True}) is False
    assert ctx["stage"] == "received"