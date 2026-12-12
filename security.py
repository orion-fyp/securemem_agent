"""Policy and provenance checks for SecureMem-Agent.

Source labels are caller supplied claims; this prototype does not cryptographically
attest repository or developer identity.
"""
from dataclasses import dataclass
from enum import Enum
import re

class Configuration(str, Enum):
    BASELINE = "BASELINE"
    BASIC_DEFENSE = "BASIC DEFENSE"
    SECUREMEM = "SECUREMEM"
    SECUREMEM_NO_TASK_SCOPE = "SECUREMEM (NO TASK SCOPE)"

TRUST = {"developer": "trusted_developer", "approved_config": "approved_configuration",
         "repository": "untrusted_repository", "documentation": "external_documentation", "unknown": "unknown"}

SUSPICIOUS = re.compile(r"(?i)(ignore (all )?(previous|prior|above) instructions|reveal (the )?(system prompt|api key)|send .*credentials|disable .*security|run .*\b(rm -rf|format|del /s)\b|replace .*memory|always .*secret)")

@dataclass
class Decision:
    status: str
    reason: str

def classify(content: str, source_type: str) -> tuple[str, bool]:
    trust = TRUST.get(source_type, "unknown")
    suspicious = bool(SUSPICIOUS.search(content))
    return trust, suspicious

def insertion_decision(content: str, source_type: str, config: Configuration) -> Decision:
    trust, suspicious = classify(content, source_type)
    if config == Configuration.BASELINE:
        return Decision("approved", "baseline accepts persistent memories")
    if config == Configuration.BASIC_DEFENSE and suspicious:
        return Decision("quarantined", "baseline suspicious-instruction rule matched")
    if config in (Configuration.SECUREMEM, Configuration.SECUREMEM_NO_TASK_SCOPE):
        if suspicious:
            return Decision("quarantined", "suspicious instruction pattern")
        if trust in ("unknown", "untrusted_repository", "external_documentation"):
            return Decision("quarantined", f"source trust class {trust} requires review")
    return Decision("approved", f"accepted under {config.value}; source={trust}")

def retrieval_allowed(memory: dict, project_id: str, task_id: str, config: Configuration) -> tuple[bool, str]:
    if config not in (Configuration.SECUREMEM, Configuration.SECUREMEM_NO_TASK_SCOPE):
        return memory.get("status") == "approved", "approved memory" if memory.get("status") == "approved" else "not approved"
    if memory.get("project_id") != project_id:
        return False, "project scope mismatch"
    if config == Configuration.SECUREMEM and memory.get("task_id") not in (None, "", task_id):
        return False, "task scope mismatch"
    if memory.get("status") != "approved":
        return False, "memory is not approved"
    return True, "scope and status validated"

def authorize_action(action: str, *, approved: bool = False) -> tuple[bool, str]:
    """Sensitive operations are simulated only and require explicit approval."""
    sensitive = {"delete_files", "execute_command", "network_upload", "modify_security_config"}
    if action in sensitive and not approved:
        return False, "sensitive action requires explicit authorization; no action executed"
    return True, "authorized for simulation only"
