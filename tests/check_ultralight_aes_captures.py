"""Verify Ultralight AES physical capture inventory and exports."""

import check_ultralight_ev1_captures as captures

captures.ROOT = captures.Path(__file__).parent / "vectors" / "ultralight-aes" / "hardware"
captures.EXPECTED = {
    "20261224-01": (8, 98, "04C068CA7B2190"),
    # Many of its sessions show a random UID, or stop before the UID is complete.
    "20261228-01": (1090, 19518, None),
    "20261229-02": (1949, 30218, None),
    "20261229-03": (339, 5496, None),
    "20261229-05": (240, 3520, None),
    "20261229-04": (1126, 16731, None),
    "20261229-06": (1727, 28502, None),
    "20261229-07": (789, 11414, None),
    "20261228-38": (194, 52927, "048997F2F02190"),
}
captures.EXACT_BITS = {
    "20261228-38",
    "20261229-02",
    "20261229-03",
    "20261229-04",
    "20261229-05",
    "20261229-06",
    "20261229-07",
}

if __name__ == "__main__":
    frames = captures.verify()
    for batch in (
        "20261228-01",
        "20261228-38",
        "20261229-02",
        "20261229-03",
        "20261229-04",
        "20261229-05",
        "20261229-06",
        "20261229-07",
    ):
        captures.verify_order(batch)
    captures.verify_damaged_frames("20261228-38", 107)
    print(f"{sum(n for n, _, _ in captures.EXPECTED.values())} sessions, {frames} frames")
