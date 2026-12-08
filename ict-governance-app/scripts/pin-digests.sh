#!/usr/bin/env bash
# Prints the current digests to paste into Dockerfile / docker-compose.yml (needs docker + network).
for i in python:3.12-slim-bookworm caddy:2.10-alpine; do
  echo "$i@$(docker buildx imagetools inspect "$i" --format '{{json .Manifest.Digest}}' | tr -d '"')"
done
