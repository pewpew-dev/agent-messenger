"""Install the public lab from a prepared local checkout, offline."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import venv

ROOT = Path(__file__).resolve().parent
MODULES = ('task_continuation', 'bird_cli', 'bird_client', 'bird_delegation', 'bird_messages', 'client', 'demo', 'device_storage', 'device_transition', 'device_backup', 'envelope', 'issuance', 'lab', 'muninn', 'gateway_input', 'handshake', 'network', 'online', 'connect_agent',
           'attachments', 'client_updates', 'device_unregister', 'invitations', 'join_link', 'poppy_fixture', 'relay', 'session_device', 'spool', 'transport')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    dest = args.destination.absolute()
    source = ROOT / '.venv'
    packages = Path('lib') / f'python{sys.version_info.major}.{sys.version_info.minor}' / 'site-packages'
    if Path(sys.prefix).resolve() != source.resolve() or not (source / packages).is_dir():
        parser.error('Run with the prepared checkout’s .venv/bin/python')
    if dest.resolve().is_relative_to(source.resolve()):
        parser.error('Choose a destination outside the source environment')
    try:
        dest.mkdir(mode=0o700)
    except FileExistsError:
        parser.error('Destination already exists; choose a new directory')
    try:
        for module in MODULES:
            shutil.copyfile(ROOT / f'{module}.py', dest / f'{module}.py')
        shutil.copyfile(ROOT / 'muninn', dest / 'muninn')
        (dest / 'muninn').chmod(0o700)
        age = dest / '.local' / 'age'
        age.mkdir(parents=True)
        for name in ('age', 'age-keygen', 'age-inspect', 'LICENSE'):
            src = ROOT / '.local' / 'age' / name
            if name != 'LICENSE' or src.is_file():
                shutil.copy(src, age / name)
        env = dest / '.venv'
        venv.EnvBuilder(with_pip=False, symlinks=True).create(env)
        shutil.copytree(source / packages, env / packages, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns('__pycache__'))
        cli = env / 'bin' / 'muninn'
        cli.symlink_to('../../muninn')
        subprocess.run([str(cli), '--help'], cwd=dest, check=True)
    except BaseException:
        shutil.rmtree(dest)
        raise


if __name__ == '__main__':
    main()