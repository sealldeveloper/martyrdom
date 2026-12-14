#!/usr/bin/env python3
"""Generate disposable analysis fixtures and run offline desktop integration tests."""
import ctypes as c
import ctypes.util
import hashlib
import os
import shutil
from pathlib import Path
import subprocess
import tempfile

from PIL import Image, ImageDraw, ImageFont


class Matrix(c.Structure):
    _fields_ = [('version', c.c_int), ('width', c.c_int), ('bits', c.POINTER(c.c_ubyte))]


def make_fixtures(folder):
    libname = ctypes.util.find_library('qrencode')
    if not libname:
        raise RuntimeError('Install libqrencode for the QR fixture')
    lib = c.CDLL(libname)
    encode = lib.QRcode_encodeString8bit
    encode.argtypes = [c.c_char_p, c.c_int, c.c_int]
    encode.restype = c.POINTER(Matrix)
    lib.QRcode_free.argtypes = [c.POINTER(Matrix)]
    lib.QRcode_free.restype = None
    code = encode(b'Martyrdom', 0, 0)
    if not code:
        raise RuntimeError('Cannot create QR fixture')
    try:
        n = code.contents.width
        qr = Image.new('L', (n+8, n+8), 255)
        for i in range(n*n):
            if code.contents.bits[i] & 1:
                qr.putpixel((4+i%n, 4+i//n), 0)
        qr.resize((300, 300), Image.Resampling.NEAREST).save(folder / 'qr.png')
    finally:
        lib.QRcode_free(code)
    blank = Image.new('RGB', (900, 400), 'white')
    text = blank.copy()
    ImageDraw.Draw(text).text((90, 130), 'EVIDENCE', fill='black', font=ImageFont.load_default(size=105))
    text.save(folder / 'ocr.png')
    blank.save(folder / 'scan.pdf', save_all=True, append_images=[text])


def verified_speech_fixture(source, folder):
    # Match the native picker test. Load only the copy whose bytes we checked.
    checkpoint = folder / 'base.en.pt'
    shutil.copyfile(source, checkpoint)
    with checkpoint.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    if digest != '25a8566e1d0c1e2231d1c762132cd20e0f96a85d16145c3a00adf5d1ac670ead':
        raise ValueError('Speech fixture requires the official Whisper base.en.pt checkpoint')
    return str(checkpoint)


def main():
    with tempfile.TemporaryDirectory(prefix='martyrdom-media-') as tmp:
        make_fixtures(Path(tmp))
        env = dict(os.environ, LAB_FIXTURES=tmp, SDL_VIDEODRIVER='dummy', SDL_AUDIODRIVER='dummy')
        args = ['cargo', 'test', '--offline', '--locked', '--', '--ignored', '--skip', 'native_model_picker']
        if not env.get('MARTYRDOM_WHISPER_MODEL'):
            print('Speech recognition skipped: set MARTYRDOM_WHISPER_MODEL to a trusted local model.', flush=True)
            args.extend(['--skip', 'offline_speech_fixture'])
        else:
            env['MARTYRDOM_WHISPER_MODEL'] = verified_speech_fixture(
                env['MARTYRDOM_WHISPER_MODEL'], Path(tmp))
        subprocess.run(args, cwd=Path(__file__).resolve().parents[1], env=env, check=True)


if __name__ == '__main__':
    main()
