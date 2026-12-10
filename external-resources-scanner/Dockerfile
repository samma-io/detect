# Base: python:3.13-slim-bookworm, pinned by the digest of its multi-arch index
# (the same pin as every other detect Dockerfile; bump them together, README
# "Base image").
ARG PYTHON_IMAGE=python:3.13-slim-bookworm@sha256:e32be0e55814a08977501ca863271d9bd02443710db8f2afaf8372e2c4508530

# The public suffix list (MPL-2.0), fetched from a pinned commit of
# github.com/publicsuffix/list and verified against a pinned hash. To update:
# pick a commit, download the file, run sha256sum, change both ARGs.
FROM ${PYTHON_IMAGE} AS psl
ARG PSL_COMMIT=46320cb23b6d1c992705ca025e47ff1ec3e2e3a5
ARG PSL_SHA256=4d0a367574d89792bf8f3ec4b6b7cc5676fb8f4af21e796bb391a00bcbcdc503
RUN python3 -c "import urllib.request; urllib.request.urlretrieve('https://raw.githubusercontent.com/publicsuffix/list/${PSL_COMMIT}/public_suffix_list.dat', '/psl.dat')" \
 && echo "${PSL_SHA256}  /psl.dat" | sha256sum -c -

# The retire.js vulnerability repository (Apache-2.0, github.com/RetireJS/retire.js,
# repository/jsrepository-v4.json) from a pinned commit, verified against a pinned
# sha256. To update: pick a commit, download the file, run sha256sum, change both ARGs.
FROM ${PYTHON_IMAGE} AS retire
ARG RETIRE_COMMIT=d85a8a0ca29f81360362993101c5072ef7556a51
ARG RETIRE_SHA256=3e8670a0e88503075d388de1fecd9ee207b35791b8cb8215dd5df58468711fe9
RUN python3 -c "import urllib.request; urllib.request.urlretrieve('https://raw.githubusercontent.com/RetireJS/retire.js/${RETIRE_COMMIT}/repository/jsrepository-v4.json', '/jsrepository.json')" \
 && echo "${RETIRE_SHA256}  /jsrepository.json" | sha256sum -c -

FROM ${PYTHON_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore \
    PLAYWRIGHT_BROWSERS_PATH=/opt/playwright

COPY external-resources-scanner/code/requirements.txt /code/requirements.txt
# Playwright's own headless Chromium build (chromium-headless-shell), the
# revision that belongs to the pinned playwright version, plus the system
# libraries it needs. Installed as root, readable by uid 1000.
# libatomic1 is needed by Playwright's bundled node driver itself.
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 \
 && pip install --no-cache-dir -r /code/requirements.txt \
 && playwright install --with-deps --only-shell chromium \
 && rm -rf /var/lib/apt/lists/* /root/.cache \
 && chmod -R a+rX /opt/playwright

COPY external-resources-scanner/code /code
COPY external-resources-scanner/data /data
COPY --from=psl /psl.dat /data/public_suffix_list.dat
COPY --from=retire /jsrepository.json /data/jsrepository.json
COPY common/samma_finding /code/samma_finding
COPY VERSION /VERSION
COPY config.yaml /config.yaml

# uid 1000, like every detect scanner. The operator runs this image with a
# read-only root, a memory-backed /dev/shm and BROWSER_NO_SANDBOX=1 (the pod is
# the sandbox); HOME and the Chromium profile live in /tmp there.
RUN groupadd -g 1000 samma \
 && useradd -m -u 1000 -g 1000 -s /bin/bash samma \
 && install -d -o 1000 -g 1000 /out

ENV HOME=/home/samma
USER 1000:1000

CMD ["python3", "/code/scan.py"]
