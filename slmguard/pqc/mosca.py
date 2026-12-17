"""Mosca's inequality (Mosca, 2015): if x + y > z, data is already at risk.

x = how long the data must remain confidential (shelf life, years)
y = how long migrating the system to quantum-safe cryptography takes (years)
z = years until a cryptographically relevant quantum computer (CRQC) exists

Because ciphertext can be harvested today and decrypted later, any system for
which x + y exceeds z has a confidentiality gap of (x + y - z) years.
"""

from __future__ import annotations


def mosca(shelf_life: float, migration: float, crqc: float) -> dict:
    if min(shelf_life, migration, crqc) < 0:
        raise ValueError("years must be non-negative")
    gap = shelf_life + migration - crqc
    at_risk = gap > 0
    return {
        "x_shelf_life": shelf_life,
        "y_migration": migration,
        "z_crqc": crqc,
        "at_risk": at_risk,
        "exposure_years": round(max(gap, 0.0), 2),
        "start_migration_by_year_offset": round(crqc - shelf_life - migration, 2),
        "verdict": (f"AT RISK: data encrypted today stays exposed for about {gap:.1f} years after a CRQC arrives. "
                    "Prioritise hybrid PQC key exchange (harvest-now-decrypt-later)."
                    if at_risk else
                    f"Within margin by {-gap:.1f} years, but start migration no later than that."),
    }
