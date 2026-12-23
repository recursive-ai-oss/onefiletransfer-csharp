#!/usr/bin/env bash
# Amazon S3: create, check, delete. "cleanup" removes what a killed run left behind. See README.md.
exec bash "$(dirname "$0")/gate.sh" aws "$@"
