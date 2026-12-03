/*
 * SPDX-FileCopyrightText: Copyright © 2025 Nanne Baars
 * SPDX-License-Identifier: MIT
 */
package org.paseto4j.commons;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.paseto4j.commons.Purpose.PURPOSE_LOCAL;
import static org.paseto4j.commons.Purpose.PURPOSE_PUBLIC;
import static org.paseto4j.commons.Version.V1;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

class TokenTest {

  private final String token =
      "v1.local.IddlRQmpk6ojcD10z1EYdLexXvYiadtY0MrYQaRnq3dnqKIWcbbpOcgXdMIkm3_3gksirTj81bvWrWkQwcUHilt-tQo7LZK8I6HCK1V78B9YeEqGNeeWXOyWWHoJQIe0d5nTdvcT2vnER6NrJ7xIowvFba6J4qMlFhBnYSxHEq9v9NlzcKsz1zscdjcAiXnEuCHyRSc.eyJraWQiOiJVYmtLOFk2aXY0R1poRnA2VHgzSVdMV0xmTlhTRXZKY2RUM3pkUjY1WVp4byJ9";

  @Test
  void tokenShouldConsistOfMinimalThreeParts() {
    assertThrows(PasetoException.class, () -> new Token("v1.local.", V1, PURPOSE_LOCAL, null));
  }

  @Test
  void emptyPartsShouldNotBeAllowed() {
    assertThrows(PasetoException.class, () -> new Token("..", V1, PURPOSE_LOCAL, null));
    assertThrows(PasetoException.class, () -> new Token("v1.\"\".", V1, PURPOSE_LOCAL, null));
  }

  @Test
  void tokenHeaderShouldMatch() {
    assertDoesNotThrow(() -> new Token("v1.local.dfksjg", V1, PURPOSE_LOCAL, null));
  }

  @Test
  void tokenDoesNotStartWithCorrectHeader() {
    assertThrows(
        PasetoException.class, () -> new Token("v1.local.dfksjg", V1, PURPOSE_PUBLIC, null));
  }

  @Test
  void noExpectedFooterPassed() {
    assertThrows(
        PasetoException.class, () -> new Token("v1.local.dfksjg.", V1, PURPOSE_LOCAL, null));
    assertThrows(
        PasetoException.class,
        () -> new Token("v1.local.dfksjg", V1, PURPOSE_LOCAL, "expectedFooter"));
  }

  @Test
  void expectedFooterPassedButNotInTheToken() {
    assertThrows(
        PasetoException.class, () -> new Token("v1.local.dfksjg.", V1, PURPOSE_LOCAL, "footer"));
  }

  @Test
  void expectedFooterEmptyOrNull() {
    assertThrows(
        PasetoException.class, () -> new Token("v1.local.dfksjg.", V1, PURPOSE_LOCAL, ""));
    assertThrows(
        PasetoException.class, () -> new Token("v1.local.dfksjg.", V1, PURPOSE_LOCAL, null));
  }

  @Test
  void footerDoesNotMatch() {
    assertThrows(PasetoException.class, () -> new Token(token, V1, PURPOSE_LOCAL, "wrong_footer"));
  }

  @Test
  void footerDoesMatch() {
    assertDoesNotThrow(
        () ->
            new Token(
                token,
                V1,
                PURPOSE_LOCAL,
                "{\"kid\":\"UbkK8Y6iv4GZhFp6Tx3IWLWLfNXSEvJcdT3zdR65YZxo\"}"));
  }

  @Test
  void shouldReturnPayload() {
    Token pasetoToken =
        new Token(
            token, V1, PURPOSE_LOCAL, "{\"kid\":\"UbkK8Y6iv4GZhFp6Tx3IWLWLfNXSEvJcdT3zdR65YZxo\"}");

    Assertions.assertEquals(
        "IddlRQmpk6ojcD10z1EYdLexXvYiadtY0MrYQaRnq3dnqKIWcbbpOcgXdMIkm3_3gksirTj81bvWrWkQwcUHilt-tQo7LZK8I6HCK1V78B9YeEqGNeeWXOyWWHoJQIe0d5nTdvcT2vnER6NrJ7xIowvFba6J4qMlFhBnYSxHEq9v9NlzcKsz1zscdjcAiXnEuCHyRSc",
        pasetoToken.getPayload());
  }

  @Test
  void shouldReturnDecodedPayload() {
    Assertions.assertArrayEquals(
        new byte[] {(byte) 0xfb, 0x7d},
        new Token("v1.local.-30", V1, PURPOSE_LOCAL, null).getDecodedPayload());
  }

  @Test
  void extraSegmentsWithoutFooterShouldBeRejected() {
    assertThrows(
        PasetoException.class, () -> new Token("v1.local.dfksjg.eA.eQ", V1, PURPOSE_LOCAL, null));
    assertThrows(
        PasetoException.class, () -> new Token("v1.local.dfksjg..", V1, PURPOSE_LOCAL, null));
  }

  @Test
  void extraSegmentsWithFooterShouldBeRejected() {
    assertThrows(
        PasetoException.class, () -> new Token("v1.local.dfksjg.Zm9v.eA", V1, PURPOSE_LOCAL, "foo"));
    assertThrows(
        PasetoException.class,
        () -> new Token("v1.local.dfksjg.Zm9v.eA.eQ", V1, PURPOSE_LOCAL, "foo"));
  }

  @Test
  void paddedPayloadShouldBeRejected() {
    assertThrows(
        PasetoException.class, () -> new Token("v1.local.dfksjg==", V1, PURPOSE_LOCAL, null));
    assertThrows(PasetoException.class, () -> new Token("v1.local.-30=", V1, PURPOSE_LOCAL, null));
  }

  @Test
  void nonCanonicalPayloadShouldBeRejected() {
    // 'f' sets unused trailing bits; the canonical encoding of the same bytes ends with 'c'
    assertDoesNotThrow(() -> new Token("v1.local.dfksjlc", V1, PURPOSE_LOCAL, null));
    assertThrows(
        PasetoException.class, () -> new Token("v1.local.dfksjlf", V1, PURPOSE_LOCAL, null));
  }

  @Test
  void payloadOutsideBase64UrlAlphabetShouldBeRejected() {
    assertThrows(
        PasetoException.class, () -> new Token("v1.local.dfk+jg", V1, PURPOSE_LOCAL, null));
    assertThrows(
        PasetoException.class, () -> new Token("v1.local.dfk/jg", V1, PURPOSE_LOCAL, null));
  }

  @Test
  void paddedFooterShouldBeRejected() {
    assertDoesNotThrow(() -> new Token("v1.local.dfksjg.Zm9vYg", V1, PURPOSE_LOCAL, "foob"));
    assertThrows(
        PasetoException.class,
        () -> new Token("v1.local.dfksjg.Zm9vYg==", V1, PURPOSE_LOCAL, "foob"));
  }
}
