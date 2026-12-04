# Coach with every core scanner preinstalled.
#   docker build -t coach .
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" coach      # scan current folder -> ./coach-reports
#   docker run --rm coach scan https://github.com/user/repo -f console
FROM python:3.12-slim

ENV COACH_HOME=/opt/coach \
    COACH_OUTPUT_DIR=/src/coach-reports \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY . /tmp/coach-src
RUN pip install /tmp/coach-src && rm -rf /tmp/coach-src \
    && coach setup --yes \
    && chmod -R a+rX /opt/coach \
    && git config --system --add safe.directory '*'

RUN useradd --create-home --uid 10001 coach
USER coach
ENV HOME=/tmp
WORKDIR /src
ENTRYPOINT ["coach"]
CMD ["scan", "/src"]
