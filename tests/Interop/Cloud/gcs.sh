#!/usr/bin/env bash
# Google Cloud Storage: create, check, delete. "cleanup" removes what a killed run left behind. See README.md.
exec bash "$(dirname "$0")/gate.sh" gcs "$@"
