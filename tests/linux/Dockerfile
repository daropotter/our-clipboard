# 24.04: Sway 1.9, only wlr-data-control. 26.04: Sway 1.11, which also has ext-data-control.
ARG BASE=ubuntu:24.04
FROM ${BASE}
RUN apt-get update && apt-get install -y --no-install-recommends \
    xvfb xauth sway libwayland-client0 libgcc-s1 \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home tester
USER tester
WORKDIR /tmp
