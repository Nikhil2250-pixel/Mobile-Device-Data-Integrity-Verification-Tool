
#include <Arduino.h>
#include "mbedtls/sha256.h"

void calculateHash(size_t remaining) {

  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);

  unsigned char buffer[1024];
  unsigned char hash[32];

  if (mbedtls_sha256_starts(&ctx, 0) != 0) {
    mbedtls_sha256_free(&ctx);
    Serial.println("ERROR: Initialization failed");
    return;
  }

  Serial.println("READY");

  while (remaining > 0) {

    size_t chunk = min(remaining, sizeof(buffer));

    size_t received = Serial.readBytes(
      (char*)buffer, chunk
    );

    if (received != chunk) {
      mbedtls_sha256_free(&ctx);
      Serial.println("ERROR: Transfer timeout");
      return;
    }

    if (mbedtls_sha256_update(
        &ctx, buffer, received) != 0) {
      mbedtls_sha256_free(&ctx);
      Serial.println("ERROR: Hash update failed");
      return;
    }

    remaining -= received;
  }

  if (mbedtls_sha256_finish(&ctx, hash) != 0) {
    mbedtls_sha256_free(&ctx);
    Serial.println("ERROR: Hash calculation failed");
    return;
  }

  mbedtls_sha256_free(&ctx);

  Serial.print("SHA256:");

  for (int i = 0; i < 32; i++) {
    Serial.printf("%02x", hash[i]);
  }

  Serial.println();
}

void setup() {

  Serial.begin(921600);
  Serial.setTimeout(10000);

  delay(1000);

  Serial.println("FORENSIC SHIELD");
  Serial.println("SHA256 ENGINE READY");
}

void loop() {

  if (Serial.available()) {

    String command = Serial.readStringUntil('\n');
    command.trim();

    if (command == "STATUS") {
      Serial.println("ESP32 STATUS: ONLINE");
    }

    else if (command == "PASS") {
      Serial.println("EVIDENCE INTEGRITY: VERIFIED");
    }

    else if (command == "FAIL") {
      Serial.println("WARNING: EVIDENCE MODIFIED");
    }

    else if (command.startsWith("HASH ")) {

      String lengthText = command.substring(5);
      bool valid = lengthText.length() > 0
                   && lengthText.length() <= 9;

      for (unsigned int i = 0;
           i < lengthText.length(); i++) {
        if (!isDigit(lengthText[i])) {
          valid = false;
        }
      }

      if (!valid) {
        Serial.println("ERROR: Invalid length");
        return;
      }

      size_t length = strtoul(
        lengthText.c_str(), NULL, 10
      );

      calculateHash(length);
    }

    else {
      Serial.println("UNKNOWN COMMAND");
    }
  }
}


