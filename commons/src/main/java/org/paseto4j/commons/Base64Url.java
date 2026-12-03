/*
 * SPDX-FileCopyrightText: Copyright © 2026 Nanne Baars
 * SPDX-License-Identifier: MIT
 */
package org.paseto4j.commons;

import static java.nio.charset.StandardCharsets.US_ASCII;

import java.security.MessageDigest;
import java.util.Base64;
import java.util.regex.Pattern;

/**
 * Strict, canonical, unpadded RFC 4648 base64url encoding as required by PASETO and PASERK.
 *
 * <p>{@link Base64#getUrlDecoder()} accepts {@code =} padding and ignores non-zero unused bits, so
 * multiple strings decode to the same bytes. This decoder accepts exactly one encoding per byte
 * sequence.
 */
public final class Base64Url {

  private static final Pattern ALPHABET = Pattern.compile("[A-Za-z0-9_-]*");

  private Base64Url() {}

  public static String encode(byte[] bytes) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  /**
   * Decodes canonical, unpadded base64url.
   *
   * @throws PasetoException if the input is padded, contains characters outside the base64url
   *     alphabet, has an impossible length or is not the canonical encoding of its bytes
   */
  public static byte[] decode(String encoded) {
    if (encoded == null || !ALPHABET.matcher(encoded).matches() || (encoded.length() & 3) == 1) {
      throw new PasetoException("Invalid base64url encoding");
    }
    byte[] decoded;
    try {
      decoded = Base64.getUrlDecoder().decode(encoded);
    } catch (IllegalArgumentException e) {
      throw new PasetoException("Invalid base64url encoding", e);
    }
    // Constant-time: PASERK also decodes secret key material through this method
    if (!MessageDigest.isEqual(encode(decoded).getBytes(US_ASCII), encoded.getBytes(US_ASCII))) {
      throw new PasetoException("Non-canonical base64url encoding");
    }
    return decoded;
  }
}
