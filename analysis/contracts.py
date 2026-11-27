"""
Contracts Module
Common data structures and validation functions for email analyzers
"""
from enum import Enum
from typing import Any, Dict, Optional
import json
import math


class BranchStatus(Enum):
    """
    Terminal states for an analysis branch.
    Each status represents an explicit outcome of an analysis attempt.
    """
    SUCCESS = "SUCCESS"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    ERROR = "ERROR"
    TIMEOUT = "TIMEOUT"
    INVALID_OUTPUT = "INVALID_OUTPUT"


class BranchResult:
    """
    Common result structure for all analyzers (Attachment, URL, Content).

    Each branch produces a BranchResult that follows this contract,
    allowing consistent handling regardless of analysis type.

    Attributes:
        status: Terminal state of the analysis branch
        confidence_in_legitimacy: Confidence score in [0.0, 1.0] or None
        findings: List of findings specific to the analysis type
        coverage_limits: Documented limitations of the analysis
        error: Error message if status is ERROR, TIMEOUT, or INVALID_OUTPUT
        structured_result: Optional structured data from LLM response
    """

    def __init__(
        self,
        status: BranchStatus,
        confidence_in_legitimacy: Optional[float] = None,
        findings: Optional[list] = None,
        coverage_limits: Optional[list] = None,
        error: Optional[str] = None,
        structured_result: Optional[dict] = None
    ):
        """
        Initialize a BranchResult.

        Args:
            status: Terminal state (SUCCESS, NOT_APPLICABLE, ERROR, TIMEOUT, INVALID_OUTPUT)
            confidence_in_legitimacy: Confidence score in [0.0, 1.0] or None
            findings: List of findings from the analysis
            coverage_limits: List of documented limitations
            error: Error message for non-SUCCESS/NOT_APPLICABLE states

        Raises:
            ValueError: If validation fails
        """
        # Validate status
        if not isinstance(status, BranchStatus):
            raise ValueError(f"status must be a BranchStatus enum value, got {type(status).__name__}")

        # Validate confidence_in_legitimacy
        if confidence_in_legitimacy is not None:
            if not self._is_valid_confidence(confidence_in_legitimacy):
                raise ValueError(
                    f"confidence_in_legitimacy must be None or a float in [0.0, 1.0], "
                    f"got {type(confidence_in_legitimacy).__name__}: {confidence_in_legitimacy}"
                )

        # Validate error field
        if error is not None and not isinstance(error, str):
            raise ValueError(f"error must be a string or None, got {type(error).__name__}")

        # NOT_APPLICABLE should not have an error (it's not a failure)
        if status == BranchStatus.NOT_APPLICABLE and error is not None:
            raise ValueError(
                "NOT_APPLICABLE status should not have an error. "
                "Use ERROR status for actual failures."
            )

        self.status = status
        self.confidence_in_legitimacy = confidence_in_legitimacy
        self.findings = findings if findings is not None else []
        self.coverage_limits = coverage_limits if coverage_limits is not None else []
        self.error = error
        self.structured_result = structured_result if structured_result is not None else None

    @staticmethod
    def _is_valid_confidence(value: Any) -> bool:
        """
        Check if value is a valid confidence score in [0.0, 1.0].

        Reuses validation logic from scoring/decision_engine.py.

        Args:
            value: Value to validate

        Returns:
            True if valid, False otherwise
        """
        if value is None:
            return False
        if isinstance(value, bool):
            return False
        if isinstance(value, str):
            return False
        try:
            conf = float(value)
            # Check bounds
            if conf < 0.0 or conf > 1.0:
                return False
            # Check for NaN
            if math.isnan(conf):
                return False
            # Check for Infinity
            if math.isinf(conf):
                return False
            return True
        except (ValueError, TypeError, OverflowError):
            return False


def _reject_invalid_constants(constant: str) -> None:
    """
    Reject invalid JSON constants (NaN, Infinity, -Infinity).
    Used as parse_constant callback for json.loads.

    Args:
        constant: The constant name being parsed

    Raises:
        ValueError: Always raised to reject the invalid constant
    """
    raise ValueError(f"Invalid JSON constant: {constant}")


def validate_llm_json(raw: str, schema: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """
    Validate a raw JSON response against a schema.

    This function provides common validation for LLM responses across all analyzers.

    Args:
        raw: Raw JSON string from LLM response
        schema: Schema definition with field specifications

    Returns:
        Validated dictionary parsed from JSON

    Raises:
        ValueError: If JSON is malformed or fails schema validation
    """
    # Parse JSON with explicit rejection of NaN/Infinity
    # Using parse_constant ensures these are rejected before they become floats
    try:
        data = json.loads(raw, parse_constant=_reject_invalid_constants)
    except json.JSONDecodeError as e:
        raise ValueError(f"JSON parse error: {e}")

    # Verify root is an object
    if not isinstance(data, dict):
        raise ValueError(f"JSON root must be an object, got {type(data).__name__}")

    # Validate required fields
    for field_name, field_spec in schema.items():
        is_required = field_spec.get('required', False)

        if field_name not in data:
            if is_required:
                raise ValueError(f"Required field '{field_name}' is missing")
            continue

        value = data[field_name]
        expected_type = field_spec.get('type')

        # Type validation
        if expected_type == 'number':
            # Reject booleans (bool is subclass of int in Python)
            if isinstance(value, bool):
                raise ValueError(
                    f"Field '{field_name}' must be a number, got boolean"
                )
            # Reject strings (including numeric strings)
            if isinstance(value, str):
                raise ValueError(
                    f"Field '{field_name}' must be a number, got string: '{value}'"
                )
            try:
                num_value = float(value)
                # Check for NaN
                if math.isnan(num_value):
                    raise ValueError(f"Field '{field_name}' must be a finite number, got NaN")
                # Check for Infinity
                if math.isinf(num_value):
                    raise ValueError(f"Field '{field_name}' must be a finite number, got infinity")
                # Check minimum
                minimum = field_spec.get('minimum')
                if minimum is not None and num_value < minimum:
                    raise ValueError(
                        f"Field '{field_name}' value {num_value} is less than minimum {minimum}"
                    )
                # Check maximum
                maximum = field_spec.get('maximum')
                if maximum is not None and num_value > maximum:
                    raise ValueError(
                        f"Field '{field_name}' value {num_value} is greater than maximum {maximum}"
                    )
            except (TypeError, ValueError) as e:
                if "not a valid number" in str(e) or "could not convert" in str(e).lower():
                    raise ValueError(f"Field '{field_name}' must be a number, got {type(value).__name__}")
                raise

        elif expected_type == 'string':
            if not isinstance(value, str):
                raise ValueError(
                    f"Field '{field_name}' must be a string, got {type(value).__name__}"
                )

        elif expected_type == 'boolean':
            if not isinstance(value, bool):
                raise ValueError(
                    f"Field '{field_name}' must be a boolean, got {type(value).__name__}"
                )

        elif expected_type == 'array':
            if not isinstance(value, list):
                raise ValueError(
                    f"Field '{field_name}' must be an array, got {type(value).__name__}"
                )

        elif expected_type == 'object':
            if not isinstance(value, dict):
                raise ValueError(
                    f"Field '{field_name}' must be an object, got {type(value).__name__}"
                )

    return data