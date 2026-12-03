/*
 * SPDX-FileCopyrightText: Copyright © 2026 Nanne Baars
 * SPDX-License-Identifier: MIT
 */
package org.paseto4j.commons;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class Base64UrlTest {

  @Test
  void roundTrip() {
    for (String s : new String[] {"", "f", "fo", "foo", "foob", "fooba", "foobar"}) {
      byte[] bytes = s.getBytes(UTF_8);
      assertArrayEquals(bytes, Base64Url.decode(Base64Url.encode(bytes)));
    }
  }

  @Test
  void encodesWithoutPaddingUsingUrlAlphabet() {
    assertEquals("-_8", Base64Url.encode(new byte[] {(byte) 0xfb, (byte) 0xff}));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "Zg==", // padding
        "Zm8=", // padding
        "Zh", // non-zero unused bits ("Zg" is canonical)
        "Zm9", // non-zero unused bits ("Zm8" is canonical)
        "Z", // impossible length
        "Zm9vY", // impossible length
        "+/8", // standard alphabet instead of url alphabet
        "Zm 9v", // whitespace
        "Zm9v\n", // newline
      })
  void rejectsNonCanonicalOrInvalidInput(String encoded) {
    assertThrows(PasetoException.class, () -> Base64Url.decode(encoded));
  }

  @Test
  void rejectsNull() {
    assertThrows(PasetoException.class, () -> Base64Url.decode(null));
  }
}
