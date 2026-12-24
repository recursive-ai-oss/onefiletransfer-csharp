#!/usr/bin/env bash
# Cloudflare R2: check a bucket or container, the run's own or a given empty one, then delete what the run wrote. "cleanup" is for a killed run. See README.md.
exec bash "$(dirname "$0")/gate.sh" r2 "$@"
