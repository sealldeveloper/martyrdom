"""Verify native benchmark milestones without launching X11 or OCR."""
from pathlib import Path
import time
import unittest
from unittest.mock import Mock, patch

from PIL import Image
import gui_live_ingest_linux as live


class FileMilestones(unittest.TestCase):
    def test_requires_first_file_heading_and_complete_total_together(self):
        empty = Image.new('RGB', (1350, 900))
        visible = Image.new('RGB', empty.size, 'white')
        first = '000-live-00000.txt'
        heading = '1,001 results'
        complete = 'complete 1,001'
        frames = [empty, visible, visible]
        # Only changed regions should need a new OCR result.
        for points in [[(280, 190), (280, 130)], [(280, 130), (5, 800)],
                       [(5, 800)], [(5, 800)]]:
            frame = frames[-1].copy()
            for point in points:
                frame.putpixel(point, (len(frames), 0, 0))
            frames.append(frame)
        texts = ['000-live-00001.txt', heading, complete,
                 first, '100 results', heading, 'incomplete 1,001',
                 'complete 11,001', complete]
        app = Mock()
        app.poll.return_value = None
        with (patch.object(live.ImageGrab, 'grab', side_effect=frames) as grab,
              patch.object(live.time, 'sleep'),
              patch.object(live, 'read_text', side_effect=texts) as ocr):
            live.measure(app, Path('.'), 1001, time.monotonic())
        self.assertEqual(grab.call_count, len(frames))
        self.assertEqual(ocr.call_count, len(texts))


class ArtifactMilestones(unittest.TestCase):
    def test_requires_matching_row_count_and_complete_in_one_frame(self):
        tabs = Image.new('RGB', (1350, 900))
        tabs.putpixel((292, 75), (0, 0, 255))
        tabs.putpixel((350, 75), (255, 255, 255))
        partial = tabs.copy()
        wrong_row = partial.copy()
        wrong_row.putpixel((276, 125), (255, 255, 255))
        unfinished = wrong_row.copy()
        unfinished.putpixel((276, 199), (255, 255, 255))
        final = unfinished.copy()
        final.putpixel((100, 800), (255, 255, 255))
        frames = [tabs, partial, partial, wrong_row, unfinished, final]
        heading = 'indexed artifacts 1,000 results'
        row = 'file type 000-live-00001.txt'
        texts = ['indexed artifacts 500 results', row, 'complete',
                 heading, 'unrelated', 'unrelated', 'unrelated',
                 heading, row, 'incomplete',
                 heading, 'illegible', 'illegible', row, 'complete']
        app = Mock()
        app.poll.return_value = None
        with (patch.object(live.ImageGrab, 'grab', side_effect=frames) as grab,
              patch.object(live.subprocess, 'run') as click,
              patch.object(live.time, 'sleep'),
              patch.object(live.time, 'monotonic', side_effect=range(12)),
              patch.object(live, 'read_text', side_effect=texts) as ocr):
            milestones = live.measure_artifacts(app, Path('.'), 1000, 0)
        self.assertEqual(milestones, (3, 9, 11))
        click.assert_called_once()
        self.assertEqual(grab.call_count, len(frames))
        self.assertEqual(ocr.call_count, len(texts))
        self.assertEqual([call.args[-1] for call in ocr.call_args_list[-4:-1]], [2, 3, 4])
