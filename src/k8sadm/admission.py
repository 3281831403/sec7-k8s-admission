"""AdmissionReview validation, label selection and admission policy pipeline."""

from __future__ import annotations

import copy
import hashlib
import json

STAGES = ("received", "parsed", "verified", "decided", "committed")

CLUSTER_SCOPED = frozenset(
    {
        "Namespace",
        "Node",
        "ClusterRole",
        "ClusterRoleBinding",
        "PersistentVolume",
        "StorageClass",
        "CustomResourceDefinition",
    }
)

_OPERATIONS = ("CREATE", "UPDATE", "DELETE")
_ASCII_ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789"


def _is_lower_alnum(ch: str) -> bool:
    return ch in _ASCII_ALNUM


def _dns_label(name) -> bool:
    if not isinstance(name, str) or not 1 <= len(name) <= 63:
        return False
    if name[0] == "-" or name[-1] == "-":
        return False
    for ch in name:
        if not (_is_lower_alnum(ch) or ch == "-"):
            return False
    return True


def _label_prefix(prefix: str) -> bool:
    if not 1 <= len(prefix) <= 253:
        return False
    for block in prefix.split("."):
        if not 1 <= len(block) <= 63:
            return False
        if not (_is_lower_alnum(block[0]) and _is_lower_alnum(block[-1])):
            return False
        for ch in block:
            if not (_is_lower_alnum(ch) or ch == "-"):
                return False
    return True


def _label_name(name: str) -> bool:
    if not 1 <= len(name) <= 63:
        return False
    if not (_is_lower_alnum(name[0]) and _is_lower_alnum(name[-1])):
        return False
    for ch in name:
        if not (_is_lower_alnum(ch) or ch in "-_."):
            return False
    return True


def _label_value(value: str) -> bool:
    if value == "":
        return True
    if len(value) > 63:
        return False
    head = value[0]
    tail = value[-1]
    if not (head.isascii() and head.isalnum() and tail.isascii() and tail.isalnum()):
        return False
    for ch in value:
        if not (ch.isascii() and ch.isalnum()) and ch not in "-_.":
            return False
    return True


def _canonical_key(raw_key):
    """Normalize one label key, or return None when it is not a valid key."""
    if not isinstance(raw_key, str):
        return None
    key = raw_key.strip().lower()
    if "/" in key:
        prefix, _, name = key.partition("/")
        if not _label_prefix(prefix):
            return None
        key = prefix + "/" + name
    else:
        name = key
    if not _label_name(name):
        return None
    return key


def parse_review(raw):
    """Parse one AdmissionReview envelope into a flat review record."""
    if not isinstance(raw, dict):
        return None
    if raw.get("kind") != "AdmissionReview":
        return None
    version = raw.get("apiVersion")
    if not isinstance(version, str) or not version.startswith("admission.k8s.io/"):
        return None
    request = raw.get("request")
    if not isinstance(request, dict):
        return None
    uid = request.get("uid")
    if not isinstance(uid, str) or not uid or len(uid) > 64:
        return None
    if any(ch.isspace() for ch in uid):
        return None
    operation = request.get("operation")
    if operation not in _OPERATIONS:
        return None
    kind = request.get("kind")
    kind_name = kind.get("kind") if isinstance(kind, dict) else None
    if not isinstance(kind_name, str) or not kind_name:
        return None
    namespace = request.get("namespace")
    if namespace is None:
        namespace = ""
    if not isinstance(namespace, str):
        return None
    namespace = namespace.strip()
    if kind_name in CLUSTER_SCOPED:
        namespace = ""
    elif not namespace:
        return None
    name = request.get("name")
    if not _dns_label(name):
        return None
    obj = request.get("object")
    if operation in ("CREATE", "UPDATE"):
        if not isinstance(obj, dict):
            return None
    elif obj is not None and not isinstance(obj, dict):
        return None
    user_info = request.get("userInfo")
    if user_info is None:
        user_info = {}
    if not isinstance(user_info, dict):
        return None
    user = user_info.get("username")
    if not isinstance(user, str) or not user:
        return None
    groups = user_info.get("groups")
    if groups is None:
        groups = []
    if not isinstance(groups, list) or any(not isinstance(g, str) for g in groups):
        return None
    return {
        "uid": uid,
        "operation": operation,
        "kind": kind_name,
        "namespace": "" if kind_name in CLUSTER_SCOPED else namespace,
        "name": name,
        "object": copy.deepcopy(obj),
        "user": user,
        "groups": list(groups),
        "dry_run": bool(request.get("dryRun")),
    }


def canonical_labels(labels):
    """Fold label keys and return the canonical mapping, or None if invalid."""
    if labels is None:
        return {}
    if not isinstance(labels, dict):
        return None
    out = {}
    for raw_key, raw_value in labels.items():
        if not isinstance(raw_value, str):
            return None
        key = _canonical_key(raw_key)
        if key is None:
            return None
        if not _label_value(raw_value):
            return None
        out[key] = raw_value
    return out


def match_selector(selector, labels):
    """Return True when the canonical label set satisfies the selector."""
    if selector is None:
        return True
    if not isinstance(selector, dict):
        return False
    canon = canonical_labels(labels)
    if canon is None:
        return False
    match_labels = selector.get("matchLabels")
    if match_labels is None:
        match_labels = {}
    if not isinstance(match_labels, dict):
        return False
    canon_selector = canonical_labels(match_labels)
    if canon_selector is None:
        return False
    for key, value in canon_selector.items():
        if canon.get(key) != value:
            return False
    expressions = selector.get("matchExpressions")
    if expressions is None:
        expressions = []
    if not isinstance(expressions, list):
        return False
    for expr in expressions:
        if not isinstance(expr, dict):
            return False
        key = _canonical_key(expr.get("key"))
        if key is None:
            return False
        operator = expr.get("operator")
        values = expr.get("values")
        if operator in ("In", "NotIn"):
            if not isinstance(values, list) or not values:
                return False
            if any(not isinstance(v, str) for v in values):
                return False
        elif operator in ("Exists", "DoesNotExist"):
            if values not in (None, []):
                return False
            values = []
        else:
            return False
        if operator == "In":
            if canon.get(key) not in values:
                return False
        elif operator == "NotIn":
            if key in canon and canon[key] in values:
                return False
        elif operator == "Exists":
            if key not in canon:
                return False
        else:
            if key in canon:
                return False
    return True


def evaluate_policy(policy, review):
    """Pick the first matching rule; unmatched requests are denied."""
    invalid = {"allowed": False, "reason": "invalid-policy", "rule": None, "patch": []}
    if not isinstance(policy, dict) or not isinstance(review, dict):
        return invalid
    rules = policy.get("rules")
    if rules is None:
        rules = []
    if not isinstance(rules, list):
        return invalid
    obj = review.get("object")
    labels = obj.get("labels") if isinstance(obj, dict) else None
    ordered = sorted(
        (rule for rule in rules if isinstance(rule, dict)),
        key=lambda rule: rule.get("priority", 0)
        if isinstance(rule.get("priority", 0), int)
        and not isinstance(rule.get("priority", 0), bool)
        else 0,
    )
    for rule in ordered:
        priority = rule.get("priority", 0)
        if not isinstance(priority, int) or isinstance(priority, bool):
            continue
        operations = rule.get("operations") or []
        if not isinstance(operations, list):
            continue
        if operations and review.get("operation") not in operations:
            continue
        if not match_selector(rule.get("selector"), labels):
            continue
        action = rule.get("action")
        if action not in ("allow", "deny"):
            return {
                "allowed": False,
                "reason": "invalid action",
                "rule": rule.get("name"),
                "patch": [],
            }
        patch = rule.get("patch") or []
        if not isinstance(patch, list):
            return {
                "allowed": False,
                "reason": "invalid patch",
                "rule": rule.get("name"),
                "patch": [],
            }
        reason = rule.get("reason") or rule.get("name") or action
        return {
            "allowed": action == "allow",
            "reason": reason,
            "rule": rule.get("name"),
            "patch": copy.deepcopy(patch),
        }
    return {"allowed": False, "reason": "no matching rule", "rule": None, "patch": []}


def new_context():
    """Create a fresh pipeline context parked at the received stage."""
    return {
        "stage": "received",
        "review": None,
        "decision": None,
        "object": None,
        "applied": [],
        "audit": [],
        "checkpoint": {"stage": "received", "object": None, "decision": None, "applied": []},
    }


def _checkpoint(ctx):
    ctx["checkpoint"] = {
        "stage": ctx["stage"],
        "object": copy.deepcopy(ctx["object"]),
        "decision": copy.deepcopy(ctx["decision"]),
        "applied": copy.deepcopy(ctx["applied"]),
    }


def advance(ctx, stage, payload=None):
    """Move exactly one stage forward, recording the payload for that stage."""
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current = STAGES.index(ctx.get("stage", "received"))
    if STAGES.index(stage) != current + 1:
        ctx["audit"].append("out-of-order:" + str(stage))
        return False
    if stage == "parsed":
        if not isinstance(payload, dict):
            return False
        ctx["review"] = copy.deepcopy(payload)
        ctx["object"] = copy.deepcopy(payload.get("object"))
    elif stage == "verified":
        if payload is not None and not isinstance(payload, dict):
            return False
    elif stage == "decided":
        if not isinstance(payload, dict):
            return False
        ctx["decision"] = copy.deepcopy(payload)
    elif stage == "committed":
        if not isinstance(payload, dict):
            return False
        ctx["object"] = copy.deepcopy(payload)
    ctx["stage"] = stage
    ctx["audit"].append("stage:" + stage)
    _checkpoint(ctx)
    return True


def rollback(ctx, reason="rollback"):
    """Restore the most recent stage checkpoint."""
    if not isinstance(ctx, dict):
        return None
    checkpoint = ctx.get("checkpoint")
    if not isinstance(checkpoint, dict):
        return None
    ctx["stage"] = checkpoint.get("stage", "received")
    ctx["object"] = copy.deepcopy(checkpoint.get("object"))
    ctx["decision"] = copy.deepcopy(checkpoint.get("decision"))
    ctx["applied"] = copy.deepcopy(checkpoint.get("applied") or [])
    ctx["audit"].append("rollback:" + str(reason))
    return ctx


def _apply_op(document, op):
    segments = [part.replace("~1", "/").replace("~0", "~") for part in op["path"].split("/")[1:]]
    if not segments:
        raise KeyError(op["path"])
    cursor = document
    for segment in segments[:-1]:
        if not isinstance(cursor, dict) or segment not in cursor:
            raise KeyError(op["path"])
        cursor = cursor[segment]
    last = segments[-1]
    if not isinstance(cursor, dict):
        raise TypeError(op["path"])
    kind = op["op"]
    if kind == "add":
        cursor[last] = copy.deepcopy(op["value"])
    elif kind == "replace":
        if last not in cursor:
            raise KeyError(op["path"])
        cursor[last] = copy.deepcopy(op["value"])
    else:
        if last not in cursor:
            raise KeyError(op["path"])
        del cursor[last]
    return document


def apply_decision(ctx, review, decision):
    """Apply the decision patch atomically and commit the resulting object."""
    if not isinstance(ctx, dict) or not isinstance(review, dict) or not isinstance(decision, dict):
        return False
    if ctx.get("stage") != "decided":
        ctx["audit"].append("apply-out-of-order")
        return False
    if not decision.get("allowed"):
        ctx["applied"] = []
        return advance(ctx, "committed", copy.deepcopy(review.get("object")))
    patch = decision.get("patch") or []
    if not isinstance(patch, list):
        return False
    deduped = {}
    for op in patch:
        if not isinstance(op, dict):
            return False
        path = op.get("path")
        if not isinstance(path, str) or not path.startswith("/"):
            return False
        if op.get("op") not in ("add", "replace", "remove"):
            return False
        if op.get("op") in ("add", "replace") and "value" not in op:
            return False
        deduped[path] = op
    ordered = sorted(deduped.values(), key=lambda op: op["path"])
    target = copy.deepcopy(review.get("object") or {})
    for op in ordered:
        try:
            target = _apply_op(target, op)
        except (KeyError, TypeError):
            ctx["audit"].append("apply-failed")
            return False
    ctx["applied"] = copy.deepcopy(ordered)
    return advance(ctx, "committed", target)


def _fingerprint(review, obj):
    payload = {
        "operation": review.get("operation"),
        "kind": review.get("kind"),
        "namespace": review.get("namespace"),
        "name": review.get("name"),
        "labels": canonical_labels((obj or {}).get("labels")),
        "object": obj,
    }
    blob = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def run_admission(raw, policy):
    """Run parse, verify, decide, patch and commit for one review."""
    ctx = new_context()

    def result(reason, fingerprint=None, ok=False):
        return {
            "uid": (ctx.get("review") or {}).get("uid"),
            "allowed": ok,
            "reason": reason,
            "rule": (ctx.get("decision") or {}).get("rule"),
            "stage": ctx["stage"],
            "object": copy.deepcopy(ctx["object"]),
            "patch": copy.deepcopy(ctx["applied"]),
            "fingerprint": fingerprint,
            "audit": list(ctx["audit"]),
        }

    review = parse_review(raw)
    if review is None:
        ctx["audit"].append("parse-failed")
        return result("invalid-review")
    advance(ctx, "parsed", review)
    obj = review.get("object")
    labels = obj.get("labels") if isinstance(obj, dict) else None
    if labels is not None and canonical_labels(labels) is None:
        ctx["audit"].append("verify-failed")
        return result("invalid-labels")
    advance(ctx, "verified")
    decision = evaluate_policy(policy, review)
    advance(ctx, "decided", decision)
    if not apply_decision(ctx, review, decision):
        rollback(ctx, "apply-failed")
        return result("apply-failed")
    return result(decision.get("reason", ""), _fingerprint(review, ctx["object"]), bool(decision.get("allowed")))
