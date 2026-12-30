#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 CinderSocket
# Prints the DFC_FEATURE_DEFINITIONS that build every MIFARE card. They are off by default.
set -euo pipefail

list=$(printf 'DFC_ENABLE_MIFARE_%s=1;' CLASSIC MINI ULTRALIGHT ULTRALIGHT_C ULTRALIGHT_EV1 \
    ULTRALIGHT_AES PLUS GEN4 CLASSIC_CLONES GEN1A ULTRALIGHT_CLONES)
printf '%s\n' "${list%;}"
