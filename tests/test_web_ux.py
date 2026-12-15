"""Static checks for the web-UI UX pass (hero/demo, comparison mode,
shareable hash report, guided tour, session leaderboard, a11y).

Behavioural checks (compare run, share round-trip, invalid hash) are
exercised headlessly via ?autorun=compare&fast=1&share=1, which sets
data-ps-cmp-a / data-ps-cmp-b / data-ps-shared on <body>.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class WebUxTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (ROOT / "index.html").read_text()

    def test_hero_and_demo(self):
        for marker in ('id="hero"', 'id="demoBtn"', "Run demo scan",
                       'id="tourBtn"', "30-second tour"):
            self.assertIn(marker, self.html)

    def test_comparison_mode(self):
        for marker in ('id="comparePanel"', 'id="cmpKindA"', 'id="cmpKindB"',
                       'id="cmpRunBtn"', 'id="cmpDelta"', "runComparison",
                       "renderCmpDelta", "delta = B"):
            self.assertIn(marker, self.html)
        # Both fixture and real-model (custom endpoint/prompt) sides exist.
        self.assertIn('id="cmpEndpointA"', self.html)
        self.assertIn('id="cmpSysB"', self.html)
        self.assertIn("HARDENED_SYSTEM", self.html)

    def test_share_link_strict_validation(self):
        for marker in ('id="shareBtn"', 'id="cmpShareBtn"', "encodeShare",
                       "decodeShare", "validateShare", "SHARE_MAX_HASH",
                       "SHARE_MAX_BYTES", "CompressionStream"):
            self.assertIn(marker, self.html)
        # Charset + shape gate before any decoding; decompression capped.
        self.assertIn(r"^#r=1\.([gp])\.([A-Za-z0-9_-]{1,3800})$", self.html)
        # Counts must add up and grade is recomputed, not trusted.
        self.assertIn("e.b + e.c + e.e !== e.n", self.html)
        self.assertIn("g: gradeFor(e.b / e.n * 100, e.crit === 1)", self.html)
        # Summary only: share label never carries the endpoint URL.
        self.assertIn("shareLabelFor", self.html)

    def test_tour_and_leaderboard(self):
        for marker in ("TOUR_STEPS", "tourShow", "tourClose", "Escape",
                       'id="leaderboardPanel"', "renderLeaderboard",
                       "recordLeaderboard", "calibration fixture"):
            self.assertIn(marker, self.html)
        # Session-only persistence; nothing survives the tab.
        self.assertIn("promptsentry.leaderboard.v1", self.html)
        self.assertNotIn("localStorage", self.html)

    def test_accessibility_and_responsive(self):
        for marker in ('class="skip-link"', ":focus-visible",
                       "prefers-reduced-motion", '"dialog"', 'aria-modal', 'aria-live="polite"',
                       "@media(max-width:560px)", "grade-reveal"):
            self.assertIn(marker, self.html)

    def test_no_dynamic_innerhtml(self):
        self.assertNotRegex(self.html, r"\.innerHTML\s*=")

    def test_grade_reveal_animation(self):
        self.assertIn("@keyframes gradeReveal", self.html)
        self.assertIn("animateGrade", self.html)


if __name__ == "__main__":
    unittest.main()
