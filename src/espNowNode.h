// espNowNode.h - ESP-NOW node library for RPINOW (ESP32 Arduino core 3.x / 4.x)
//
// Broadcast hello, plus unicast to the Pi: when a frame from the Pi
// ("hello from pi N", or any PSK-authenticated non-ESP frame in
// encrypted mode) is received, the Pi's sender MAC is learned
// from the frame header and registered as a peer, so sendPi() can
// reach the Pi. The Pi's stock firmware does not report broadcast
// vendor action frames to the host; unicast to its own MAC is
// reported. That is the RPINOW way.
//
// Features:
//   - Channel following: fixed channel, follow home AP SSID
//     (beginFollowAP), or scan channels 1..13 for the Pi (beginScanForPi).
//   - Opt-in AES-128-GCM application-layer encryption (setPsk /
//     setPskPassphrase) with replay protection, compatible with
//     rpiNow(..., psk=...). Note: NOT wire-compatible with Espressif
//     PMK/LMK CCMP encryption (stock BCM43438 cannot inject LMKs and
//     CCMP does not encrypt broadcast frames).
//
// Usage:
//   #include <espNowNode.h>
//   espNowNode node;
//   void setup() { Serial.begin(115200); node.begin(); }
//   void loop()  { node.loop(); node.sendBroadcast("hello"); }

#ifndef ESP_NOW_NODE_H
#define ESP_NOW_NODE_H

#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>

// Display-only option: with ESPNOW_MASK_MAC 1, printed MAC addresses
// show only the OUI (maker) part, as AA:BB:CC:XX:XX:XX(label), so
// serial logs and screenshots carry no device-unique address.
// Communication itself is unchanged.
#ifndef ESPNOW_MASK_MAC
#define ESPNOW_MASK_MAC 1
#endif

#define RPINOW_CRYPTO_MAGIC    0xE1
#define RPINOW_CRYPTO_VERSION  0x01
#define RPINOW_CRYPTO_HDR_LEN  10
#define RPINOW_CRYPTO_TAG_LEN  16
#define RPINOW_CRYPTO_OVERHEAD (RPINOW_CRYPTO_HDR_LEN + RPINOW_CRYPTO_TAG_LEN)

class espNowNode {
 public:
  // Receive callback: sender MAC, payload, length.
  typedef void (*recvCallback)(const uint8_t *srcMac,
                               const uint8_t *data, int len);

  espNowNode();

  // Station mode, fixed channel, ESP-NOW init, broadcast peer.
  bool begin(uint8_t channel = 1);

  // Follow home AP's 2.4 GHz channel by scanning for `ssid` (no Wi-Fi
  // association). Falls back to `fallbackChannel` if SSID is not found.
  // If `rescanTimeoutMs` > 0 and no Pi frame arrives for that duration,
  // loop() re-scans `ssid` and updates the channel if the AP moved.
  bool beginFollowAP(const char *ssid, uint8_t fallbackChannel = 1,
                     uint32_t rescanTimeoutMs = 30000);

  // Hop channels 1..13 (dwelling `dwellMs` each) until a frame from the Pi
  // is heard, or fall back to `fallbackChannel`. If `rescanTimeoutMs` > 0
  // and silence exceeds it, loop() re-scans channels 1..13.
  bool beginScanForPi(uint16_t dwellMs = 350, uint8_t fallbackChannel = 1,
                      uint32_t rescanTimeoutMs = 30000);

  // Switch Wi-Fi and ESP-NOW peers to a new 2.4 GHz channel (1..14).
  bool setChannel(uint8_t ch);
  uint8_t getChannel() const { return channel; }

  // Opt-in application-layer AES-128-GCM encryption (non-wire-compatible
  // with ESP-NOW PMK/LMK CCMP). Call before or after begin().
  bool setPsk(const uint8_t key[16]);
  bool setPskPassphrase(const char *passphrase);
  void clearPsk();
  bool isEncrypted() const { return pskEnabled; }

  // On-device AES-128-GCM seal/open + tamper-rejection self-test.
  bool selfTestCrypto();
  bool cryptoReady() const { return pskEnabled && cryptoSelfTestOk; }
  int lastCryptoError() const { return lastCryptoStatus; }
  uint32_t rxDroppedCount() const { return rxDropped; }

  // Call from loop(): drains RX queue, adds learned Pi peer, handles re-sync.
  void loop();

  bool sendBroadcast(const char *msg);
  bool sendBroadcast(const uint8_t *data, size_t len);

  // Unicast to the learned Pi. False until the Pi is learned.
  bool sendPi(const char *msg);
  bool sendPi(const uint8_t *data, size_t len);

  bool piKnown() const { return piPeerKnown; }
  const char *chipName() const;

  // Optional user callback, called for every accepted frame (from loop()).
  void setOnReceive(recvCallback cb) { userCb = cb; }

 private:
  static const uint8_t RX_QUEUE_SLOTS = 4;

  struct ReplayEntry {
    uint8_t mac[6];
    uint32_t bootId;
    uint32_t maxCtr;
    uint64_t mask;
    bool used;
  };

  struct RxFrame {
    uint8_t srcMac[6];
    uint16_t len;
    uint8_t data[1470];
  };

  static void onDataRecv(const void *info, const uint8_t *data, int len);
  void enqueueRecv(const uint8_t *srcMac, const uint8_t *data, int len);
  void drainRecvQueue();
  void handleRecv(const uint8_t *srcMac, const uint8_t *data, int len);
  bool sendRaw(const uint8_t *dstMac, const uint8_t *data, size_t len);
  uint8_t scanApChannel(const char *ssid);
  bool scanChannelsForPi(uint16_t dwellMs);
  void lockCrypto();
  void unlockCrypto();
  bool importPsaKeyLocked();
  void destroyPsaKeyLocked();
  bool sealPayload(const uint8_t *pt, size_t ptLen,
                   uint8_t *out, size_t *outLen);
  bool openPayload(const uint8_t *srcMac, const uint8_t *in, size_t inLen,
                   uint8_t *ptOut, size_t ptOutSize, size_t *ptLen);
  bool checkAndRecordReplay(const uint8_t *srcMac, uint32_t bootId,
                            uint32_t ctr);

  uint8_t channel;
  uint8_t staMac[6];
  uint8_t piMac[6];
  uint8_t pendingPiMac[6];
  bool piPeerKnown;
  bool piPeerPending;
  bool pskEnabled;
  bool cryptoSelfTestOk;
  int lastCryptoStatus;
  uint8_t psk[16];
  uint32_t bootId;
  uint32_t txCounter;
  char followSsid[33];
  bool followApMode;
  bool scanPiMode;
  uint16_t scanDwellMs;
  uint32_t rescanTimeoutMs;
  unsigned long lastPiHeardMs;
  ReplayEntry replayTable[8];
  volatile uint8_t rxHead;
  volatile uint8_t rxTail;
  volatile uint32_t rxDropped;
  RxFrame rxQueue[RX_QUEUE_SLOTS];
  uint8_t rxWorkBuf[1470];
  uint8_t rxPtBuf[1470];
  uint8_t txSealBuf[1470];
  SemaphoreHandle_t cryptoMutex;
  recvCallback userCb;
  static espNowNode *instance;
};

#endif  // ESP_NOW_NODE_H
