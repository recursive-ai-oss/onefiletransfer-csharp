#!/usr/bin/env bash
# Cloudflare R2: create, check, delete. "cleanup" removes what a killed run left behind. See README.md.
exec bash "$(dirname "$0")/gate.sh" r2 "$@"
