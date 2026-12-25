"""Verify Ultralight AES physical capture inventory and exports."""

import check_ultralight_ev1_captures as captures

captures.ROOT = captures.Path(__file__).parent / "vectors" / "ultralight-aes" / "hardware"
captures.EXPECTED = {"20261224-01": (8, 98, "04C068CA7B2190")}

if __name__ == "__main__":
    print(f"8 sessions, {captures.verify()} frames")
