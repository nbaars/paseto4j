/*
 * SPDX-FileCopyrightText: Copyright © 2025 Nanne Baars
 * SPDX-License-Identifier: MIT
 */
package org.paseto4j.commons;

import static java.lang.String.format;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.paseto4j.commons.Conditions.isNullOrEmpty;
import static org.paseto4j.commons.Conditions.verify;

import java.security.MessageDigest;
import java.util.Locale;

/** Representation of a Paseto token */
public class Token {

  private final String[] tokenParts;
  private final TokenAlgorithm tokenAlgorithm;
  private final String tokenString;
  private final byte[] decodedPayload;

  Token(String tokenString, TokenAlgorithm tokenAlgorithm, String footer) {
    this.tokenString = tokenString;
    this.tokenParts = tokenString.split("\\.", -1);
    this.tokenAlgorithm = tokenAlgorithm;

    verify(
        tokenString.startsWith(tokenAlgorithm.header()),
        "Token should start with " + tokenAlgorithm.header());

    if (isNullOrEmpty(footer)) {
      verify(
          tokenParts.length == 3,
          "No footer has been passed, so the token should consist of exactly 3 parts");
    } else {
      verify(
          tokenParts.length == 4,
          "A non-empty footer has been passed, so the token should consist of exactly 4 parts");
    }

    validateTokenParts();
    this.decodedPayload = Base64Url.decode(tokenParts[2]);
    verifyFooter(footer);
  }

  public Token(String tokenString, Version version, Purpose purpose, String footer) {
    this(tokenString, new TokenAlgorithm(version, purpose), footer);
  }

  private void validateTokenParts() {
    for (int i = 0; i < 3; i++) {
      verify(
          !isNullOrEmpty(tokenParts[i]),
          format(Locale.ROOT, "Token part %d cannot be null or empty", i));
    }
  }

  public String getPayload() {
    return tokenParts[2];
  }

  /** The payload segment, decoded from canonical unpadded base64url. */
  public byte[] getDecodedPayload() {
    return decodedPayload.clone();
  }

  private void verifyFooter(String footer) {
    if (!isNullOrEmpty(footer)) {
      verify(
          MessageDigest.isEqual(Base64Url.decode(tokenParts[3]), footer.getBytes(UTF_8)),
          "footer does not match");
    }
  }

  public byte[] header() {
    return tokenAlgorithm.header().getBytes(UTF_8);
  }

  @Override
  public String toString() {
    return tokenString;
  }
}
