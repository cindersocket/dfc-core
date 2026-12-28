"""Verify Ultralight AES physical capture inventory and exports."""

import check_ultralight_ev1_captures as captures

captures.ROOT = captures.Path(__file__).parent / "vectors" / "ultralight-aes" / "hardware"
captures.EXPECTED = {
    "20261224-01": (8, 98, "04C068CA7B2190"),
    # Many of its sessions show a random UID, or stop before the UID is complete.
    "20261228-01": (1090, 19518, None),
}

if __name__ == "__main__":
    frames = captures.verify()
    captures.verify_order("20261228-01")
    print(f"{sum(n for n, _, _ in captures.EXPECTED.values())} sessions, {frames} frames")
