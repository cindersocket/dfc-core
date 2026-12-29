"""Verify Ultimate Magic Card physical capture inventory and exports."""

import check_ultralight_ev1_captures as captures

BATCH = "20261229-40"
captures.ROOT = captures.Path(__file__).parent / "vectors" / "gen4" / "hardware"
# The card takes any UID, and these sessions give it several.
captures.EXPECTED = {BATCH: (322, 41074, None)}
captures.EXACT_BITS = {BATCH}

if __name__ == "__main__":
    frames = captures.verify()
    captures.verify_order(BATCH)
    print(f"{captures.EXPECTED[BATCH][0]} sessions, {frames} frames")
