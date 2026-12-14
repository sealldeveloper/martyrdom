"""Pure regressions for OCR-coordinate mistakes found by real X11 acceptance."""

import pathlib
import tomllib
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import gui_preview_linux as preview
import gui_source_summary_linux as summary
import gui_strings_linux as strings


class LiveWindow:
    def poll(self):
        return None


class OcrHelperTests(unittest.TestCase):
    def test_native_copy_uses_system_clipboard_backend(self):
        manifest = pathlib.Path(__file__).resolve().parents[1] / "Cargo.toml"
        with manifest.open("rb") as handle:
            eframe = tomllib.load(handle)["dependencies"]["eframe"]
        # Without this feature egui-winit accepts CopyText but stores the data
        # only inside the application, misleading the CSV export confirmation.
        self.assertIn("clipboard", eframe["features"])

    def test_summary_refuses_coordinates_during_reflowing_refresh(self):
        with self.assertRaisesRegex(AssertionError, "refresh is still moving"):
            summary.assert_no_status_error([[('refreshing...', 740.0, 130.0, 60.0, 15.0)]])
        summary.assert_no_status_error([[('refresh', 740.0, 130.0, 55.0, 15.0)]])

    def test_merged_dialog_button_requires_an_exact_word(self):
        line = [[("addsource", 174.0, 302.0, 65.0, 11.0)]]
        self.assertEqual(
            summary.visible(line, "add", "source", y_min=280, y_max=450),
            (206, 307),
        )
        self.assertIsNone(summary.visible(line, "add", "case", y_min=280))

    def test_selected_summary_tab_ocr_may_include_button_border(self):
        lines = [[("overview", 422.5, 231.0, 56.5, 17.0),
                  ("(storage", 493.0, 226.0, 52.0, 24.0),
                  ("&", 551.0, 228.0, 6.0, 20.0),
                  ("files", 561.0, 226.0, 24.0, 24.0),
                  (")", 591.0, 226.0, 6.0, 24.0)]]
        self.assertEqual(summary.visible(lines, "storage", x_min=255, y_min=90), (519, 238))
        self.assertIsNone(summary.visible(lines, "store", x_min=255, y_min=90))

    def test_selected_overview_ocr_may_include_smart_quote(self):
        lines = [[('|', 393.5, 226.5, 6.0, 23.0),
                  ('overview”', 405.0, 226.5, 61.5, 23.0),
                  ('storage', 482.0, 233.5, 45.0, 12.0)]]
        self.assertEqual(summary.visible(lines, 'overview', x_min=255, y_min=90), (435, 238))
        self.assertIsNone(summary.visible(lines, 'view', x_min=255, y_min=90))

    def test_case_field_caret_distortion_requires_persisted_exact_name(self):
        self.assertTrue(strings.case_field_looks_typed("Strings 004]", "Strings 001"))
        self.assertTrue(strings.case_field_looks_typed("Preview 004]", "Preview 001"))
        self.assertFalse(strings.case_field_looks_typed("", "Preview 001"))
        self.assertFalse(strings.case_field_looks_typed("Different 001", "Preview 001"))

    def test_dialog_retry_clicks_only_before_a_rendered_field(self):
        with patch.object(strings, "visible", side_effect=[None, (1306, 12), (450, 175)]) as visible, \
             patch.object(strings, "focus_window") as focus, \
             patch.object(strings.gui, "click") as click, \
             patch.object(strings.gui, "until", side_effect=lambda action, timeout: action() or action()):
            self.assertEqual(strings.open_new_case_dialog(LiveWindow(), pathlib.Path(".")),
                             (450, 175))
        self.assertEqual(visible.call_count, 3)
        focus.assert_called_once()
        click.assert_called_once_with((1306, 12))

    def test_inspector_drag_uses_rendered_divider_and_checks_motion(self):
        initial = [[('inspector', 448.5, 755.5, 66.5, 10.0)]]
        moved = [[('inspector', 448.5, 468.5, 66.5, 10.0)]]
        with patch.object(strings, 'screenshot', side_effect=[(None, initial), (None, moved)]), \
             patch.object(strings, 'focus_window'), \
             patch.object(strings, 'run') as move, \
             patch.object(strings.gui, 'until', side_effect=lambda action, timeout: action()):
            strings.expand_inspector(LiveWindow(), pathlib.Path('.'))
        args = move.call_args.args
        self.assertEqual(args[:4], ('xdotool', 'mousemove', '--sync', '900'))
        self.assertIn('mousedown', args)
        self.assertIn('mouseup', args)

    def test_tab_pointer_uses_exact_token_not_neighboring_control(self):
        line = [[('artifacts', 695.5, 786.5, 50.0, 11.0),
                 ('preview', 769.5, 787.5, 46.0, 10.0)]]
        self.assertEqual(strings.find(line, 'preview', x_min=255, y_min=80), (792, 792))
        self.assertIsNone(strings.find(line, 'view', x_min=255, y_min=80))
        self.assertEqual(strings.find([[('colorchecker.png', 460.0, 210.0, 120.0, 15.0)]],
                                      'colorchecker', x_min=255), (520, 217))

    def test_preview_file_selection_targets_clickable_name_not_path(self):
        with patch.object(preview, "visible", side_effect=[(510, 257), (520, 730)]) as visible, \
             patch.object(preview.screen, "expand_inspector"), \
             patch.object(preview.gui, "click") as click, \
             patch.object(preview.gui, "until", side_effect=lambda action, timeout: action()):
            preview.select_file(LiveWindow(), pathlib.Path("."), "sourcecanary.html")
        click.assert_called_once_with((510, 257))
        _, _, _, stem = visible.call_args_list[0].args
        self.assertEqual(stem, "sourcecanary")
        self.assertEqual(visible.call_args_list[0].kwargs["x_min"], 275)
        self.assertLessEqual(visible.call_args_list[0].kwargs["x_max"], 510)

    def test_strings_file_selection_targets_clickable_name_not_path(self):
        with patch.object(strings, "visible", side_effect=[(315, 207), (310, 540), (550, 503), (320, 600)]) as visible, \
             patch.object(strings.gui, "click") as click, \
             patch.object(strings.gui, "until", side_effect=lambda action, timeout: action()):
            strings.select_indexed_file(LiveWindow(), pathlib.Path("."), "beta.bin")
        self.assertEqual([c.args[0] for c in click.call_args_list], [(315, 207), (550, 503)])
        self.assertEqual([c.args[3] for c in visible.call_args_list],
                         ["beta.bin", "indexed file", "strings", "filter text"])
        self.assertEqual(visible.call_args_list[0].kwargs["x_min"], 280)
        self.assertLessEqual(visible.call_args_list[0].kwargs["x_max"], 420)

    def test_html_canary_requires_actual_full_script_tag_in_screenshot_crop(self):
        screenshot = pathlib.Path("html-screenshot.png")
        with patch.object(preview.screen, "run", side_effect=lambda *args:
                          "<script>PREVIEW CANARY 7391</script>\n" if args[0] == "tesseract" else "") as process:
            self.assertTrue(preview.script_canary_visible(screenshot, pathlib.Path("."), 646))
        self.assertIn("860x42+275+633", process.call_args_list[0].args)
        with patch.object(preview.screen, "run", side_effect=lambda *args:
                          "<div>Rendered page</div>\n" if args[0] == "tesseract" else ""):
            self.assertFalse(preview.script_canary_visible(screenshot, pathlib.Path("."), 646))

    def test_preview_color_detector_crops_below_a_low_heading(self):
        label_y = 773
        top = label_y + 10
        height = min(190, 900 - top)
        width = 900
        pixels = bytearray(width * height * 3)
        for y in range(2, 2 + preview.HEIGHT):
            for x in range(193, 193 + preview.WIDTH):
                quadrant = ((y - 2) >= preview.HEIGHT // 2) * 2 + ((x - 193) >= preview.WIDTH // 2)
                offset = (y * width + x) * 3
                pixels[offset:offset + 3] = bytes(preview.COLORS[quadrant])
        with patch.object(preview.subprocess, "run", return_value=SimpleNamespace(stdout=bytes(pixels))) as crop:
            self.assertTrue(preview.image_quadrants_visible(pathlib.Path("synthetic.png"),
                                                            pathlib.Path("."), label_y))
        self.assertIn(f"900x{height}+255+{top}", crop.call_args.args[0])

    def test_dialog_submit_uses_unscaled_ocr_on_real_frame(self):
        # Full-screen enlarged/inverted OCR loses this compact dark button.
        image = pathlib.Path('/tmp/martyrdom-preview-gui-failure-wnf9en24/case-filled-probe.png')
        if image.is_file():
            import gui_smoke_linux as gui
            raw = gui.words(image, image.parent)
            self.assertEqual(strings.find(raw, 'create case', x_max=800, y_min=169, y_max=450),
                             (309, 291))
        # A unit fixture remains valid without retained synthetic screenshots.
        self.assertEqual(strings.find([[('create', 273.0, 282.5, 42.0, 18.0),
                                        ('case', 319.5, 282.5, 25.5, 18.0)]],
                                      'create case', x_max=800, y_min=169, y_max=450),
                         (309, 291))

    def test_strings_copy_notice_stays_within_pointer_ocr_word_cap(self):
        # The passing real screenshot has six words before "page". The OCR
        # pointer matcher intentionally checks no more than five at once.
        words = [[("copied", 8.5, 33.0, 39.5, 12.0),
                  ("csv", 52.0, 34.0, 22.5, 9.0),
                  ("for", 78.5, 33.0, 16.5, 10.0),
                  ("this", 99.0, 33.0, 20.0, 10.0),
                  ("strings", 122.5, 34.0, 38.0, 11.0),
                  ("page", 165.0, 36.0, 27.0, 9.0)]]
        self.assertEqual(strings.find(words, "copied csv for this", y_max=145), (63, 39))
        self.assertIsNone(strings.find(words, "copied csv for this strings page", y_max=145))

    def test_reopened_case_uses_unscaled_sidebar_ocr(self):
        # Enlarging/inverting the entire frame lost the real case label after
        # restart, although the original screenshot showed "Preview 001".
        words = [[("preview", 16.5, 129.5, 46.0, 10.0),
                  ("001", 65.5, 129.5, 19.5, 10.0)]]
        with patch.object(strings.gui, "capture", return_value=pathlib.Path("mock.png")) as capture, \
             patch.object(strings.gui, "words", return_value=words) as recognize, \
             patch.object(strings, "screenshot", side_effect=AssertionError("scaled OCR lost the case")):
            self.assertEqual(
                strings.visible(LiveWindow(), pathlib.Path("."), "reopen-case.png",
                                "preview 001", x_max=255, y_min=50, y_max=500),
                (50, 134),
            )
        capture.assert_called_once()
        self.assertFalse(recognize.call_args.kwargs["topbar"])

    def test_toolbar_uses_high_contrast_strip_and_right_edge_coordinates(self):
        words = [[("new", 1280.0, 8.0, 25.0, 9.0),
                  ("case", 1309.0, 10.0, 24.0, 8.0)]]
        with patch.object(strings.gui, "capture", return_value=pathlib.Path("mock.png")) as capture, \
             patch.object(strings.gui, "words", return_value=words) as recognize, \
             patch.object(strings, "screenshot", side_effect=AssertionError("full OCR is wrong")):
            self.assertEqual(
                strings.visible(LiveWindow(), pathlib.Path("."), "toolbar.png",
                                "new case", x_min=900, y_max=55),
                (1306, 12),
            )
        capture.assert_called_once()
        self.assertTrue(recognize.call_args.kwargs["topbar"])


if __name__ == "__main__":
    unittest.main()
