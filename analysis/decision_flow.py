"""
Decision Flow Module - T11

Fonction pure de résolution de décision à partir du résultat d'agrégation.
Aucun LLM, aucune connexion DB (le module importe scoring.decision_engine, qui importe database.*).

Contract:
- input: aggregation_result (dict with success, degraded, confidence_in_legitimacy, ...)
- output: DecisionResult (immutable dataclass with decision, status, degraded, confidence)
"""

from dataclasses import dataclass
from typing import Any, Optional
from scoring.decision_engine import decide, _map_decision_to_status


@dataclass(frozen=True)
class DecisionResult:
    """
    Résultat immutable de la résolution de décision.

    Attributes:
        decision: "AUTO_RELEASE", "HUMAN_VALIDATION", or "QUARANTINE"
        status: "ALLOWED", "PENDING_REVIEW", or "QUARANTINED"
        degraded: bool - True if aggregation was degraded
        confidence: Optional[float] - confidence_in_legitimacy from aggregation
    """
    decision: str
    status: str
    degraded: bool
    confidence: Optional[float]


def _is_valid_degraded(value: Any) -> bool:
    """Check if value is a valid boolean for degraded field."""
    return isinstance(value, bool)


def _extract_confidence(aggregation_result: dict) -> Optional[float]:
    """
    Extract confidence_in_legitimacy from aggregation_result.

    Returns None if:
    - aggregation_result is not a dict
    - key absent, value is None, or value invalid
    Never returns a default value.
    """
    # First check: aggregation_result must be a dict
    if not isinstance(aggregation_result, dict):
        return None

    confidence = aggregation_result.get("confidence_in_legitimacy")

    # Valid confidence must be a float in [0.0, 1.0]
    if confidence is None:
        return None

    if not isinstance(confidence, (int, float)):
        return None

    # Reject bool (bool is subclass of int)
    if isinstance(confidence, bool):
        return None

    # Reject NaN and Infinity
    import math
    if isinstance(confidence, float):
        if math.isnan(confidence) or math.isinf(confidence):
            return None

    # Check bounds
    if confidence < 0.0 or confidence > 1.0:
        return None

    return float(confidence)


def _is_degraded_effectif(aggregation_result: dict) -> bool:
    """
    Determine effective degraded status from aggregation_result.

    Returns True if:
    - aggregation_result is not a dict
    - "degraded" key is absent or not a bool
    - "success" key is not True
    - confidence is None (from _extract_confidence)

    Otherwise returns the value of "degraded" key.
    """
    # Must be a dict
    if not isinstance(aggregation_result, dict):
        return True

    # Check success - must be True for non-degraded
    success = aggregation_result.get("success")
    if success is not True:
        return True

    # Check degraded key exists and is a bool
    degraded = aggregation_result.get("degraded")
    if not _is_valid_degraded(degraded):
        return True

    # Check confidence is valid (not None)
    confidence = _extract_confidence(aggregation_result)
    if confidence is None:
        return True

    # All checks passed, use the degraded value
    return degraded


def resolve_decision(aggregation_result: dict) -> DecisionResult:
    """
    Resolve decision from aggregation result.

    This function:
    1. Reads confidence_in_legitimacy WITHOUT DEFAULT (absent -> None)
    2. Determines effective degraded status
    3. Calls decide() with confidence and degraded
    4. Maps decision to email status via _map_decision_to_status()
    5. Never reads "decision" or "final_decision" from aggregation

    Rules:
    - degraded=True -> AUTO_RELEASE is STRICTLY FORBIDDEN
    - confidence=None or invalid -> degraded=True behavior
    - No numeric fallback (no 0.5)
    - No reading of "decision" or "final_decision" from aggregation

    Args:
        aggregation_result: Result from LLMAggregator.aggregate_analyses()

    Returns:
        DecisionResult with decision, status, degraded, confidence
    """
    # Extract confidence (no default - absent means None)
    confidence = _extract_confidence(aggregation_result)

    # Determine effective degraded status
    degraded = _is_degraded_effectif(aggregation_result)

    # Get decision from decide() - the single source of truth
    decision = decide(confidence, degraded=degraded)

    # Get status from mapping
    status = _map_decision_to_status(decision)

    return DecisionResult(
        decision=decision,
        status=status,
        degraded=degraded,
        confidence=confidence
    )


if __name__ == "__main__":
    # Quick self-test
    print("Testing decision_flow module...")

    # Test 1: Normal case with high confidence
    result1 = resolve_decision({
        "success": True,
        "degraded": False,
        "confidence_in_legitimacy": 0.99
    })
    assert result1.decision == "AUTO_RELEASE", f"Expected AUTO_RELEASE, got {result1.decision}"
    assert result1.status == "ALLOWED", f"Expected ALLOWED, got {result1.status}"
    assert result1.confidence == 0.99
    assert result1.degraded is False
    print("Test 1 PASSED: High confidence -> AUTO_RELEASE")

    # Test 2: Degraded with high confidence - AUTO_RELEASE forbidden
    result2 = resolve_decision({
        "success": True,
        "degraded": True,
        "confidence_in_legitimacy": 0.99
    })
    assert result2.decision != "AUTO_RELEASE", f"AUTO_RELEASE forbidden when degraded"
    assert result2.degraded is True
    print("Test 2 PASSED: Degraded -> AUTO_RELEASE forbidden")

    # Test 3: Missing confidence (None) -> degraded
    result3 = resolve_decision({
        "success": True,
        "degraded": False,
        "confidence_in_legitimacy": None
    })
    assert result3.confidence is None
    assert result3.decision == "HUMAN_VALIDATION"
    print("Test 3 PASSED: None confidence -> degraded")

    # Test 4: Missing degraded key -> degraded
    result4 = resolve_decision({
        "success": True,
        "confidence_in_legitimacy": 0.5
    })
    assert result4.degraded is True
    print("Test 4 PASSED: Missing degraded key -> degraded")

    # Test 5: Missing success key -> degraded
    result5 = resolve_decision({
        "degraded": False,
        "confidence_in_legitimacy": 0.5
    })
    assert result5.degraded is True
    print("Test 5 PASSED: Missing success key -> degraded")

    # Test 6: success=False -> degraded
    result6 = resolve_decision({
        "success": False,
        "degraded": False,
        "confidence_in_legitimacy": 0.5
    })
    assert result6.degraded is True
    print("Test 6 PASSED: success=False -> degraded")

    # Test 7: Non-dict input -> degraded
    result7 = resolve_decision("not a dict")
    assert result7.degraded is True
    print("Test 7 PASSED: Non-dict -> degraded")

    # Test 8: Keys "decision" and "final_decision" are IGNORED
    result8 = resolve_decision({
        "success": True,
        "degraded": False,
        "confidence_in_legitimacy": 0.99,
        "decision": "QUARANTINE",  # Should be ignored
        "final_decision": "QUARANTINE"  # Should be ignored
    })
    assert result8.decision == "AUTO_RELEASE", "decision key should be ignored"
    print("Test 8 PASSED: 'decision' and 'final_decision' keys ignored")

    print("\nAll tests PASSED!")