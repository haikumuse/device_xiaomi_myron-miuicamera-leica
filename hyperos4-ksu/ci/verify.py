"""Check the actual packaged APK, resources, and ODM payload."""
from pathlib import Path
from zipfile import ZipFile, ZIP_STORED
import io
import json
import re
import sys

inputs, archive, signed = map(Path, sys.argv[1:])
app = 'product/priv-app/MiuiCamera/MiuiCamera.apk'


def content(z):
    return {name for name in z.namelist()
            if not re.fullmatch(r'META-INF/(MANIFEST\.MF|[^/]+\.(SF|RSA|EC|DSA))', name, re.I)}


def check(condition, message):
    if not condition:
        raise ValueError(message)


with ZipFile(archive) as module:
    for entry in module.infolist():
        check(entry.compress_type == ZIP_STORED, f'compressed entry: {entry.filename}')
        check(not entry.flag_bits & 0x09, f'encrypted or streamed: {entry.filename}')
        check(entry.file_size == entry.compress_size, f'invalid size: {entry.filename}')
    check(module.read('module.prop').startswith(b'id=myron_leica_camera\n'), 'wrong module root')
    check(module.testzip() is None, 'module CRC')
    files = set(module.namelist())
    check(len(files) == len(module.namelist()), 'duplicate ZIP paths')
    check(not any(f.endswith(('.p12', '.jks', '.keystore', '.pem')) for f in files), 'key in archive')
    for name in ['module.prop', 'sepolicy.rule', 'common.sh', 'customize.sh', 'post-fs-data.sh', 'service.sh']:
        check(module.read(name), name)
    spec = json.loads(Path(__file__).with_name('cn405.json').read_text())
    for prefix in ['myron/odm', 'pudding/odm']:
        for path in spec[prefix]['files']:
            data = module.read('odm/' + path)
            if prefix == 'pudding/odm':
                check(data == (inputs / prefix / path).read_bytes(), path)
            else:
                expected = bytearray((inputs / prefix / path).read_bytes())
                if path.endswith('libmicamera_adapter.so'):
                    expected[0x96754:0x96760] = bytes.fromhex('5f2403d500008052c0035fd6')
                else:
                    expected[0x2a98c:0x2a990] = bytes.fromhex('1f2003d5')
                check(data == expected, path)
    for p in Path('configs/camera').rglob('*'):
        if p.is_file():
            check(module.read('odm/etc/camera/' + p.relative_to('configs/camera').as_posix()) == p.read_bytes(), p)
    raw = module.read(app)
    check(raw == signed.read_bytes(), 'APK differs from signed file')
    with ZipFile(io.BytesIO(raw)) as built, ZipFile(inputs / 'myron' / app) as stock:
        check(built.testzip() is None, 'APK CRC')
        check(content(stock) == content(built), 'APK entry mismatch')
        for key in content(stock):
            if not re.fullmatch(r'classes\d*\.dex', key):
                check(stock.read(key) == built.read(key), key)
        check(b'Lcom/android/camera/compat/MyronLeica;' in built.read('classes11.dex'), 'missing Myron class')
print('Verified camera resources, module scripts, configs and camera libraries')

