"""Clean neutral Python module that must produce zero findings."""

import math


def compute_circle_area(radius: float) -> float:
    """Uses `pi` and `server` identifiers to verify no noisy false positives."""
    server_scale = 1.0
    return math.pi * (radius**2) * server_scale


LOCAL_HOST = "127.0.0.1"
IPV6_LOOPBACK = "::1"
PUBLIC_DNS = "8.8.8.8"
NON_CGNAT_PUBLIC = "100.1.2.3"
