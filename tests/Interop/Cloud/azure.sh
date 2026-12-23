#!/usr/bin/env bash
# Azure Blob Storage: check an empty bucket or container, then delete what the run wrote. "cleanup" is for a killed run. See README.md.
exec bash "$(dirname "$0")/gate.sh" azure "$@"
