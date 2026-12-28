"""Offline PyPI target: run `uv build` at the prepared repository root."""
import gzip
import hashlib
import io
from pathlib import Path
import tarfile

from . import build_wheel as kit

# Conservative baseline for the tested dependency set and libc memfd_create.
# Pin the audited static linux/amd64 v1 executables even inside an unpacked
# sdist, which deliberately excludes the upstream tarball and unused plugins.
TAG = 'py3-none-manylinux_2_34_x86_64'
AGE_FILES = {
    'age': '6626cb0c408c915ed7a0142e07a372407b7026acc851ae9850bdfed17f5707af',
    'age-keygen': 'bcc001aa922dd062ebc8a83385abac101737e3cab7e7efc316097c374fabb7e3',
    'age-inspect': '8335bc01e1aafbcb18d58d6e83ba0ba261fa2aad891736e5a07627fb694c486f',
    'LICENSE': 'afbdb4e07a359499db587ae632815809b1fc1670a92d5449af112ce9a67833a2',
}


def verified_age():
    vendor = kit.ROOT / 'age'
    if vendor.is_dir():
        files = {name: (vendor / name).read_bytes() for name in AGE_FILES}
    else:
        files = kit.age_files(kit.ROOT / '.local')
    for name, digest in AGE_FILES.items():
        if hashlib.sha256(files[name]).hexdigest() != digest:
            raise ValueError(f'unexpected age SHA-256: {name}')
    return files


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    return kit.write_wheel(wheel_directory, TAG, verified_age(), kit.metadata(listing=True))


def build_sdist(sdist_directory, config_settings=None):
    filename = f'{kit.STEM}.tar.gz'
    paths = ['connection_interview.json', 'pyproject.toml', 'LICENSE', 'requirements.txt', 'distkit/pyproject.toml',
             'distkit/build_pypi.py', 'distkit/build_wheel.py', 'distkit/launcher.py',
             'distkit/PYPI.md']
    paths.extend(f'{module}.py' for module in kit.MODULES)
    files = {path: (kit.ROOT / path).read_bytes() for path in paths}
    files['PKG-INFO'] = kit.metadata(listing=True)
    files.update({f'age/{name}': data for name, data in verified_age().items()})
    with (
        (Path(sdist_directory) / filename).open('wb') as dest,
        gzip.GzipFile(filename='', mode='wb', fileobj=dest, mtime=0, compresslevel=6) as stream,
        tarfile.open(fileobj=stream, mode='w', format=tarfile.PAX_FORMAT) as archive,
    ):
        for path, data in sorted(files.items()):
            item = tarfile.TarInfo(f'{kit.STEM}/{path}')
            item.mode = 0o755 if path.startswith('age/age') else 0o644
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))
    return filename
