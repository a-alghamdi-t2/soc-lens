"""KSC's own verdict on a device (batch 3, 12/10): its status (OK / Critical / Warning) and the reasons.

KLHST_WKS_STATUS_ID is 0 OK, 1 Critical, 2 Warning. KLHST_WKS_STATUS_MASK says why, one bit per reason.
The bit meanings are from the KSC 14 Open API docs ("extended status mask",
https://support.kaspersky.com/help/KSC/14/KSCAPI/a00008.html), written here in plain words.
"""

STATUS = {0: "ok", 1: "critical", 2: "warning"}

REASONS = {
    0: "Network Agent is installed and the device is online, but the agent is inactive",
    1: "Real-time protection has not been running for too long",
    2: "The Kaspersky app is installed but not running",
    3: "Too many viruses detected",
    4: "Real-time protection differs from the level set by the administrator",
    5: "The Kaspersky app is not installed",
    6: "The last full scan was too long ago",
    7: "The antivirus databases are too old",
    8: "Network Agent has been inactive for too long",
    9: "The license has expired",
    10: "Too many untreated objects",
    11: "A restart has been pending for too long",
    12: "Incompatible applications are installed",
    13: "The device has vulnerabilities",
    14: "The last search for Windows updates was too long ago",
    15: "The encryption status is not as required",
    16: "Mobile device settings break the security policy",
    17: "There are unhandled incidents",
    18: "The status was set by the Kaspersky app on the device",
    19: "Low disk space, or synchronisation errors",
}


def status(status_id: int | None) -> str | None:
    """ok, critical, warning, or None when KSC gave no status."""
    return STATUS.get(status_id) if status_id is not None else None


def reasons(mask: int | None) -> list[str]:
    """The reasons behind a status, in bit order. Unknown bits are named by number."""
    if not mask:
        return []
    return [REASONS.get(bit, f"Reason {bit}") for bit in range(mask.bit_length()) if mask >> bit & 1]
