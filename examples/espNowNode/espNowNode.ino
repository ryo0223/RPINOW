// espNowNode.ino - RPINOW ESP-NOW node sample
//
// Broadcast "hello from <chip> N" every 5 s, and once the Pi is
// learned from its hello, also unicast "hello unicast from <chip> N"
// to the Pi. One sketch for ESP32, ESP32-C3, ESP32-S3 and ESP32-C6
// (Arduino core 3.x / 4.x). Station mode, fixed channel 1.

#include <espNowNode.h>

espNowNode node;
static unsigned long sendCounter = 0;
static unsigned long unicastCounter = 0;
static unsigned long lastSendMs = 0;

void setup() {
  Serial.begin(115200);
  delay(500);

  // Optional: enable application-layer AES-128-GCM encryption (must match Pi --psk)
  // node.setPskPassphrase("my-secret-psk");

  // Channel options (pick one):
  // 1) Fixed channel (e.g., 1 or your home AP channel):
  node.begin(1);
  // 2) Follow home AP SSID without associating:
  // node.beginFollowAP("MyHomeSSID", /*fallbackChannel=*/1);
  // 3) Scan channels 1..13 until the Pi is heard:
  // node.beginScanForPi(/*dwellMs=*/350, /*fallbackChannel=*/1);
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
