#!/usr/bin/env bash
# Back-compat wrapper: the generic cloner is now scripts/clone-target.sh.
# This keeps the old entry point working for the omarchy target.
exec bash "$(dirname "$0")/clone-target.sh" omarchy
