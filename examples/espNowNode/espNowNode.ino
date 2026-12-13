// espNowNode.ino - RPINOW ESP-NOW node sample
//
// Broadcast "hello from <chip> N" every 5 s, and once the Pi is
// learned from its hello, also unicast "hello unicast from <chip> N"
// to the Pi. One sketch for ESP32, ESP32-C3, ESP32-S3 and ESP32-C6
// (Arduino core 3.x / 4.x). Station mode, fixed channel 1.
//
// Note for ESP32-C6 USB-Serial/JTAG (/dev/ttyACM0): compile with
//   --fqbn esp32:esp32:esp32c6:CDCOnBoot=cdc
// so Serial output is routed over USB instead of UART0 pins.

#include <espNowNode.h>

espNowNode node;
static unsigned long sendCounter = 0;
static unsigned long unicastCounter = 0;
static unsigned long lastSendMs = 0;

static void blinkStatus(uint8_t count, uint16_t onMs, uint16_t offMs) {
#ifdef LED_BUILTIN
  pinMode(LED_BUILTIN, OUTPUT);
  for (uint8_t i = 0; i < count; i++) {
    digitalWrite(LED_BUILTIN, HIGH);
    delay(onMs);
    digitalWrite(LED_BUILTIN, LOW);
    delay(offMs);
  }
#else
  (void)count;
  (void)onMs;
  (void)offMs;
#endif
}

void setup() {
  Serial.begin(115200);
  delay(500);

  // Channel options (pick one):
  // 1) Fixed channel (e.g., 1 or your home AP channel):
  bool ok = node.begin(1);
  // 2) Follow home AP SSID without associating:
  // bool ok = node.beginFollowAP("MyHomeSSID", /*fallbackChannel=*/1);
  // 3) Scan channels 1..13 until the Pi is heard:
  // bool ok = node.beginScanForPi(/*dwellMs=*/350, /*fallbackChannel=*/1);
  if (!ok) {
    Serial.println("ERROR: node.begin() failed");
    blinkStatus(5, 80, 80);
  }

  // Optional: enable application-layer AES-128-GCM encryption (must match Pi --psk)
  // node.setPskPassphrase("my-secret-psk");
  if (node.isEncrypted()) {
    if (node.selfTestCrypto()) {
      blinkStatus(2, 200, 150);  // 2 blinks: encrypted + crypto self-test PASS
    } else {
      Serial.printf("ERROR: crypto self-test failed (status=%d)\n",
                    node.lastCryptoError());
      blinkStatus(5, 80, 80);    // 5 fast blinks: crypto self-test FAIL
    }
  } else if (ok) {
    blinkStatus(1, 200, 150);    // 1 blink: plain mode ready
  }
}

void loop() {
  node.loop();

  unsigned long now = millis();
  if (now - lastSendMs >= 5000) {
    lastSendMs = now;
    char msg[64];
    snprintf(msg, sizeof(msg), "hello from %s %lu",
             node.chipName(), sendCounter++);
    node.sendBroadcast(msg);
    Serial.printf("TX broadcast: %s\n", msg);

    if (node.piKnown()) {
      char umsg[64];
      snprintf(umsg, sizeof(umsg), "hello unicast from %s %lu",
               node.chipName(), unicastCounter++);
      node.sendPi(umsg);
      Serial.printf("TX unicast to Pi: %s\n", umsg);
    }
  }
}
