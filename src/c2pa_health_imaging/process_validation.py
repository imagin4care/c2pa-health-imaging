from __future__ import annotations

import re
from typing import Any, Protocol


class ProcessActionLike(Protocol):
    name: str
    software: str | None
    parameters: dict[str, Any]


MAX_PROCESS_ACTIONS = 32
MAX_PARAMETER_COUNT = 16
MAX_PARAMETER_KEY_LENGTH = 64
MAX_PARAMETER_VALUE_LENGTH = 256
MAX_NAME_LENGTH = 128
MAX_SOFTWARE_LENGTH = 128

PHI_BLOCKED_KEYS = frozenset(
    {
        "patient_id",
        "patientid",
        "patient_name",
        "patientname",
        "accession_number",
        "accessionnumber",
        "study_instance_uid",
        "series_instance_uid",
        "sop_instance_uid",
        "mrn",
        "date_of_birth",
        "dob",
        "ssn",
        "social_security_number",
    }
)


class ProcessChainValidationError(ValueError):
    """Raised when process chain data violates safety constraints."""


def _normalize_key(key: str) -> str:
    return re.sub(r"[^a-z0-9_]", "", key.lower())


def validate_process_action(action: ProcessActionLike) -> None:
    if len(action.name) > MAX_NAME_LENGTH:
        raise ProcessChainValidationError("process action name exceeds maximum length")
    if action.software and len(action.software) > MAX_SOFTWARE_LENGTH:
        raise ProcessChainValidationError("process action software exceeds maximum length")
    if len(action.parameters) > MAX_PARAMETER_COUNT:
        raise ProcessChainValidationError("process action has too many parameters")
    for key, value in action.parameters.items():
        if len(key) > MAX_PARAMETER_KEY_LENGTH:
            raise ProcessChainValidationError(f"parameter key too long: {key}")
        if len(str(value)) > MAX_PARAMETER_VALUE_LENGTH:
            raise ProcessChainValidationError(f"parameter value too long for key: {key}")
        if _normalize_key(key) in PHI_BLOCKED_KEYS:
            raise ProcessChainValidationError(
                f"parameter key '{key}' is blocked because it may contain PHI"
            )


def validate_process_chain(actions: list[ProcessActionLike]) -> None:
    if len(actions) > MAX_PROCESS_ACTIONS:
        raise ProcessChainValidationError("process chain exceeds maximum action count")
    for action in actions:
        validate_process_action(action)
