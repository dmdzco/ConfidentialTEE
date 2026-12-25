# syntax=docker.io/docker/dockerfile:1.7.1@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# Rootless Cloud Run image for the Threadline graph scheduler: the standalone service in tee/scheduler/, which imports
# nothing from tee_platform or tee/shared, so only its own folder and hash-locked requirements go in.
# Build reproducibly via tee/infra/gcp/images/repro_build.py --role scheduler.

FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS scheduler

ARG SOURCE_DATE_EPOCH

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONNOUSERSITE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app \
    PORT=8080

WORKDIR /app

COPY tee/scheduler/requirements.lock /tmp/requirements.lock
RUN python3 -B -m pip install --no-cache-dir --no-compile --require-hashes --no-deps --only-binary=:all: -r /tmp/requirements.lock \
 && python3 -B -m pip check \
 && rm -f /tmp/requirements.lock \
 && python3 -B -c "import pathlib, sysconfig; roots = sorted({pathlib.Path(sysconfig.get_paths()[k]) for k in ('purelib', 'platlib')}); [p.unlink() for r in roots for p in sorted(r.rglob('direct_url.json'))]; [p.write_text('\n'.join(sorted(p.read_text(encoding='utf-8').splitlines())) + '\n', encoding='utf-8') for r in roots for p in sorted(r.rglob('*.dist-info/RECORD'))]; [p.unlink() for r in roots for p in sorted(r.rglob('*.pyc'))]"

COPY tee/scheduler/ /app/tee/scheduler/

RUN rm -rf /app/tee/scheduler/tests \
 && printf 'scheduler:x:10001:\n' >> /etc/group \
 && printf 'scheduler:x:10001:10001::/nonexistent:/usr/sbin/nologin\n' >> /etc/passwd \
 && printf 'scheduler:!:0:0:99999:7:::\n' >> /etc/shadow \
 && chmod -R a+rX,a-w /app

USER 10001:10001
EXPOSE 8080

CMD ["sh", "-c", "exec uvicorn tee.scheduler.app:app --host 0.0.0.0 --port ${PORT:-8080} --no-access-log --no-server-header"]
