// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (c) 2026 CinderSocket
package com.cindersocket.dfc;

/**
 * What a credential file holds, from its first octets.
 *
 * @param text whether it is the text encoding
 * @param version format version
 * @param cardType the value that the credential format lists
 */
public record DfcCredentialFileInfo(boolean text, int version, int cardType) {}
