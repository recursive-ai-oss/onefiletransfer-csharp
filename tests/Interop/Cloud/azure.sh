#!/usr/bin/env bash
# Azure Blob Storage: check a bucket or container, the run's own or a given empty one, then delete what the run wrote. "cleanup" is for a killed run. See README.md.
exec bash "$(dirname "$0")/gate.sh" azure "$@"
