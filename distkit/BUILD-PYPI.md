# PyPI용 Python 패키지 빌드

저장소 루트에서 Linux x86_64, Python 3.11 이상, uv, binutils, Twine을 사용합니다. `setup-local.sh`로 의존성과 검증된 age를 준비한 다음 **새 출력 폴더**에 빌드합니다. 아래 명령은 업로드하지 않습니다.

```sh
sh setup-local.sh
uv build --offline --python .venv/bin/python --out-dir dist-pypi .
.venv/bin/python -B -m unittest distkit.test_pypi
twine check --strict dist-pypi/*.whl dist-pypi/*.tar.gz
sha256sum dist-pypi/*.whl dist-pypi/*.tar.gz
```

루트의 PEP 517 백엔드는 sdist를 만든 뒤 그 안에서 wheel을 빌드합니다. sdist에는 Python 원본과 빌드에 필요한 파일, 검증한 age 실행 파일 3개와 라이선스만 넣습니다. 다시 빌드할 때는 네 파일의 SHA-256을 각각 검사합니다. sdist 파일명에는 플랫폼 태그가 없지만 다른 플랫폼용 바이너리를 제공하는 것은 아닙니다.

age v1.4.0은 Linux amd64 v1용 정적 Go ELF입니다. `readelf`로 인터프리터·동적 의존성·GLIBC 버전 참조가 없음을 확인합니다. `manylinux_2_34_x86_64`는 age 자체의 하한이 아니라 검증한 cryptography 의존성 wheel과 Linux `memfd_create`를 고려한 보수적 기준입니다. age를 갱신할 때는 정적 링크와 CPU 기준을 다시 검사한 뒤 해시를 갱신하세요.

README의 `uv build --wheel --out-dir dist distkit`은 체크섬이 고정된 셀프호스팅 전용입니다. 해당 wheel은 PyPI 대상이 아닙니다. PyPI 설명은 상대 링크와 로컬 설치 파일의 해시를 가져오지 않고 [별도 Markdown](PYPI.md)을 사용합니다.
