// espNowNode.cpp - see espNowNode.h

#include "espNowNode.h"

#include <WiFi.h>
#include <esp_mac.h>
#include <esp_now.h>
#include <esp_random.h>
#include <esp_wifi.h>
#if __has_include(<mbedtls/gcm.h>) && __has_include(<mbedtls/sha256.h>)
#include <mbedtls/gcm.h>
#include <mbedtls/sha256.h>
#define RPINOW_USE_PSA_CRYPTO 0
#elif __has_include(<psa/crypto.h>)
#include <psa/crypto.h>
#define RPINOW_USE_PSA_CRYPTO 1
#else
#error "Neither mbedtls/gcm.h nor psa/crypto.h is available"
#endif

static const uint8_t BROADCAST_MAC[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

espNowNode *espNowNode::instance = NULL;

espNowNode::espNowNode()
    : channel(1),
      piPeerKnown(false),
      piPeerPending(false),
      pskEnabled(false),
      bootId(0),
      txCounter(0),
      followApMode(false),
      scanPiMode(false),
      scanDwellMs(350),
      rescanTimeoutMs(0),
      lastPiHeardMs(0),
      cryptoMutex(NULL),
      userCb(NULL) {
  memset(staMac, 0, sizeof(staMac));
  memset(piMac, 0, sizeof(piMac));
  memset(pendingPiMac, 0, sizeof(pendingPiMac));
  memset(psk, 0, sizeof(psk));
  memset(followSsid, 0, sizeof(followSsid));
  memset(replayTable, 0, sizeof(replayTable));
  memset(rxPtBuf, 0, sizeof(rxPtBuf));
  memset(txSealBuf, 0, sizeof(txSealBuf));
  instance = this;
}

const char *espNowNode::chipName() const {
#if defined(CONFIG_IDF_TARGET_ESP32C3)
  return "ESP32-C3";
#elif defined(CONFIG_IDF_TARGET_ESP32S3)
  return "ESP32-S3";
#elif defined(CONFIG_IDF_TARGET_ESP32C6)
  return "ESP32-C6";
#elif defined(CONFIG_IDF_TARGET_ESP32)
  return "ESP32";
#else
  return "ESP";
#endif
}

static void printMac(const uint8_t *mac) {
  Serial.printf("%02X:%02X:%02X:%02X:%02X:%02X",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

// Short display label for a node name ("ESP32-S3" -> "S3").
static const char *shortLabel(const char *name) {
  if (strcmp(name, "ESP32-S3") == 0) return "S3";
  if (strcmp(name, "ESP32-C3") == 0) return "C3";
  if (strcmp(name, "ESP32-C6") == 0) return "C6";
  return name;
}

static void printMacMasked(const uint8_t *mac, const char *label) {
  Serial.printf("%02X:%02X:%02X:XX:XX:XX(%s)",
                mac[0], mac[1], mac[2], label);
}

static void printMacForLog(const uint8_t *mac, const char *label) {
#if ESPNOW_MASK_MAC
  printMacMasked(mac, label);
#else
  (void)label;
  printMac(mac);
#endif
}

static void writeBE32(uint8_t *dst, uint32_t v) {
  dst[0] = (uint8_t)((v >> 24) & 0xFF);
  dst[1] = (uint8_t)((v >> 16) & 0xFF);
  dst[2] = (uint8_t)((v >> 8) & 0xFF);
  dst[3] = (uint8_t)(v & 0xFF);
}

static uint32_t readBE32(const uint8_t *src) {
  return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
         ((uint32_t)src[2] << 8) | (uint32_t)src[3];
}

// Node name out of a payload of the form "hello from <NAME> <n>".
// Returns an empty string when the payload has another shape.
static void payloadName(const uint8_t *data, int len, char *out, size_t outSize) {
  char buf[96];
  int n = len < (int)sizeof(buf) - 1 ? len : (int)sizeof(buf) - 1;
  memcpy(buf, data, n);
  buf[n] = '\0';
  out[0] = '\0';
  const char *p = strstr(buf, "hello from ");
  if (p == NULL) {
    return;
  }
  p += strlen("hello from ");
  size_t i = 0;
  while (p[i] != '\0' && p[i] != ' ' && i < outSize - 1) {
    out[i] = p[i];
    i++;
  }
  out[i] = '\0';
}

void espNowNode::lockCrypto() {
  if (cryptoMutex == NULL) {
    cryptoMutex = xSemaphoreCreateMutex();
  }
  if (cryptoMutex != NULL) {
    xSemaphoreTake(cryptoMutex, portMAX_DELAY);
  }
}

void espNowNode::unlockCrypto() {
  if (cryptoMutex != NULL) {
    xSemaphoreGive(cryptoMutex);
  }
}

bool espNowNode::setPsk(const uint8_t key[16]) {
  if (key == NULL) {
    Serial.println("setPsk failed: NULL key");
    return false;
  }
#if RPINOW_USE_PSA_CRYPTO
  lockCrypto();
  psa_status_t st = psa_crypto_init();
  unlockCrypto();
  if (st != PSA_SUCCESS) {
    Serial.printf("setPsk: psa_crypto_init failed: %d\n", (int)st);
    return false;
  }
#endif
  memcpy(psk, key, 16);
  bootId = esp_random();
  txCounter = 0;
  memset(replayTable, 0, sizeof(replayTable));
  pskEnabled = true;
  return true;
}

bool espNowNode::setPskPassphrase(const char *passphrase) {
  if (passphrase == NULL || passphrase[0] == '\0') {
    Serial.println("setPskPassphrase failed: empty passphrase");
    return false;
  }
  uint8_t digest[32];
#if RPINOW_USE_PSA_CRYPTO
  lockCrypto();
  psa_status_t st = psa_crypto_init();
  if (st != PSA_SUCCESS) {
    unlockCrypto();
    Serial.printf("setPskPassphrase: psa_crypto_init failed: %d\n", (int)st);
    return false;
  }
  size_t hashLen = 0;
  st = psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)passphrase,
                        strlen(passphrase), digest, sizeof(digest), &hashLen);
  unlockCrypto();
  if (st != PSA_SUCCESS || hashLen != sizeof(digest)) {
    Serial.printf("setPskPassphrase: psa_hash_compute failed: %d (len=%u)\n",
                  (int)st, (unsigned)hashLen);
    return false;
  }
#else
  mbedtls_sha256((const uint8_t *)passphrase, strlen(passphrase), digest, 0);
#endif
  return setPsk(digest);
}

void espNowNode::clearPsk() {
  memset(psk, 0, sizeof(psk));
  memset(replayTable, 0, sizeof(replayTable));
  pskEnabled = false;
}

bool espNowNode::sealPayload(const uint8_t *pt, size_t ptLen,
                             uint8_t *out, size_t *outLen) {
  if (!pskEnabled) {
    Serial.println("sealPayload failed: pskEnabled=false");
    return false;
  }
  txCounter++;
  if (txCounter == 0) {
    bootId = esp_random();
    txCounter = 1;
  }
  out[0] = RPINOW_CRYPTO_MAGIC;
  out[1] = RPINOW_CRYPTO_VERSION;
  writeBE32(out + 2, bootId);
  writeBE32(out + 6, txCounter);

  uint8_t nonce[12];
  memcpy(nonce, staMac + 2, 4);
  writeBE32(nonce + 4, bootId);
  writeBE32(nonce + 8, txCounter);

  uint8_t aad[16];
  memcpy(aad, staMac, 6);
  memcpy(aad + 6, out, RPINOW_CRYPTO_HDR_LEN);

#if RPINOW_USE_PSA_CRYPTO
  lockCrypto();
  psa_status_t st = psa_crypto_init();
  if (st != PSA_SUCCESS) {
    unlockCrypto();
    Serial.printf("sealPayload: psa_crypto_init failed: %d\n", (int)st);
    return false;
  }
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
  psa_set_key_bits(&attr, 128);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
  psa_set_key_algorithm(&attr, PSA_ALG_GCM);

  psa_key_id_t keyId = {};
  st = psa_import_key(&attr, psk, sizeof(psk), &keyId);
  psa_reset_key_attributes(&attr);
  if (st != PSA_SUCCESS) {
    unlockCrypto();
    Serial.printf("sealPayload: psa_import_key failed: %d\n", (int)st);
    return false;
  }

  const uint8_t dummy = 0;
  const uint8_t *ptIn = (ptLen > 0) ? pt : &dummy;
  size_t ctTagLen = 0;
  st = psa_aead_encrypt(keyId, PSA_ALG_GCM, nonce, sizeof(nonce),
                        aad, sizeof(aad), ptIn, ptLen,
                        out + RPINOW_CRYPTO_HDR_LEN,
                        ptLen + RPINOW_CRYPTO_TAG_LEN, &ctTagLen);
  psa_destroy_key(keyId);
  unlockCrypto();
  if (st != PSA_SUCCESS || ctTagLen != ptLen + RPINOW_CRYPTO_TAG_LEN) {
    Serial.printf("sealPayload: psa_aead_encrypt failed: %d (ctTagLen=%u, expected=%u)\n",
                  (int)st, (unsigned)ctTagLen,
                  (unsigned)(ptLen + RPINOW_CRYPTO_TAG_LEN));
    return false;
  }
#else
  mbedtls_gcm_context gcm;
  mbedtls_gcm_init(&gcm);
  int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, psk, 128);
  if (rc == 0) {
    rc = mbedtls_gcm_crypt_and_tag(
        &gcm, MBEDTLS_GCM_ENCRYPT, ptLen, nonce, sizeof(nonce),
        aad, sizeof(aad), pt, out + RPINOW_CRYPTO_HDR_LEN,
        RPINOW_CRYPTO_TAG_LEN, out + RPINOW_CRYPTO_HDR_LEN + ptLen);
  }
  mbedtls_gcm_free(&gcm);
  if (rc != 0) {
    Serial.printf("sealPayload: mbedtls_gcm failed: %d\n", rc);
    return false;
  }
#endif
  *outLen = RPINOW_CRYPTO_HDR_LEN + ptLen + RPINOW_CRYPTO_TAG_LEN;
  return true;
}

bool espNowNode::checkAndRecordReplay(const uint8_t *srcMac,
                                      uint32_t peerBootId, uint32_t ctr) {
  int slot = -1;
  for (int i = 0; i < 8; i++) {
    if (replayTable[i].used && memcmp(replayTable[i].mac, srcMac, 6) == 0) {
      slot = i;
      break;
    }
    if (!replayTable[i].used && slot < 0) {
      slot = i;
    }
  }
  if (slot < 0) {
    slot = 0;  // evict slot 0 if >8 peers
    replayTable[slot].used = false;
  }
  ReplayEntry &e = replayTable[slot];
  if (!e.used || e.bootId != peerBootId) {
    memcpy(e.mac, srcMac, 6);
    e.bootId = peerBootId;
    e.maxCtr = ctr;
    e.mask = 1ULL;
    e.used = true;
    return true;
  }
  if (ctr > e.maxCtr) {
    uint32_t shift = ctr - e.maxCtr;
    e.mask = (shift < 64) ? ((e.mask << shift) | 1ULL) : 1ULL;
    e.maxCtr = ctr;
    return true;
  }
  uint32_t delta = e.maxCtr - ctr;
  if (delta >= 64 || (e.mask & (1ULL << delta)) != 0) {
    return false;
  }
  e.mask |= (1ULL << delta);
  return true;
}

bool espNowNode::openPayload(const uint8_t *srcMac, const uint8_t *in,
                             size_t inLen, uint8_t *ptOut, size_t *ptLen) {
  if (!pskEnabled || inLen < RPINOW_CRYPTO_OVERHEAD) {
    Serial.printf("openPayload: rejected (psk=%d, len=%u)\n",
                  (int)pskEnabled, (unsigned)inLen);
    return false;
  }
  if (in[0] != RPINOW_CRYPTO_MAGIC || in[1] != RPINOW_CRYPTO_VERSION) {
    Serial.printf("openPayload: bad header magic=0x%02X ver=0x%02X\n",
                  in[0], in[1]);
    return false;
  }
  uint32_t peerBootId = readBE32(in + 2);
  uint32_t ctr = readBE32(in + 6);
  if (ctr == 0) {
    Serial.println("openPayload: ctr=0 rejected");
    return false;
  }
  size_t ctLen = inLen - RPINOW_CRYPTO_OVERHEAD;
  uint8_t nonce[12];
  memcpy(nonce, srcMac + 2, 4);
  writeBE32(nonce + 4, peerBootId);
  writeBE32(nonce + 8, ctr);

  uint8_t aad[16];
  memcpy(aad, srcMac, 6);
  memcpy(aad + 6, in, RPINOW_CRYPTO_HDR_LEN);

#if RPINOW_USE_PSA_CRYPTO
  lockCrypto();
  psa_status_t st = psa_crypto_init();
  if (st != PSA_SUCCESS) {
    unlockCrypto();
    Serial.printf("openPayload: psa_crypto_init failed: %d\n", (int)st);
    return false;
  }
  psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
  psa_set_key_bits(&attr, 128);
  psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DECRYPT);
  psa_set_key_algorithm(&attr, PSA_ALG_GCM);

  psa_key_id_t keyId = {};
  st = psa_import_key(&attr, psk, sizeof(psk), &keyId);
  psa_reset_key_attributes(&attr);
  if (st != PSA_SUCCESS) {
    unlockCrypto();
    Serial.printf("openPayload: psa_import_key failed: %d\n", (int)st);
    return false;
  }

  size_t decLen = 0;
  st = psa_aead_decrypt(keyId, PSA_ALG_GCM, nonce, sizeof(nonce),
                        aad, sizeof(aad),
                        in + RPINOW_CRYPTO_HDR_LEN,
                        ctLen + RPINOW_CRYPTO_TAG_LEN,
                        ptOut, ctLen, &decLen);
  psa_destroy_key(keyId);
  unlockCrypto();
  if (st != PSA_SUCCESS || decLen != ctLen) {
    Serial.printf("openPayload: psa_aead_decrypt failed: %d (decLen=%u, ctLen=%u)\n",
                  (int)st, (unsigned)decLen, (unsigned)ctLen);
    return false;
  }
#else
  mbedtls_gcm_context gcm;
  mbedtls_gcm_init(&gcm);
  int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, psk, 128);
  if (rc == 0) {
    rc = mbedtls_gcm_auth_decrypt(
        &gcm, ctLen, nonce, sizeof(nonce), aad, sizeof(aad),
        in + RPINOW_CRYPTO_HDR_LEN + ctLen, RPINOW_CRYPTO_TAG_LEN,
        in + RPINOW_CRYPTO_HDR_LEN, ptOut);
  }
  mbedtls_gcm_free(&gcm);
  if (rc != 0) {
    Serial.printf("openPayload: mbedtls_gcm_auth_decrypt failed: %d\n", rc);
    return false;
  }
#endif
  if (!checkAndRecordReplay(srcMac, peerBootId, ctr)) {
    Serial.printf("openPayload: replay rejected (bootId=0x%08lX ctr=%lu)\n",
                  (unsigned long)peerBootId, (unsigned long)ctr);
    return false;
  }
  *ptLen = ctLen;
  return true;
}

bool espNowNode::setChannel(uint8_t ch) {
  if (ch < 1 || ch > 14) {
    return false;
  }
  esp_err_t err = esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
  if (err != ESP_OK) {
    Serial.printf("esp_wifi_set_channel(%u) failed: %d\n", ch, (int)err);
    return false;
  }
  channel = ch;

  esp_now_peer_info_t peer = {};
  memcpy(peer.peer_addr, BROADCAST_MAC, 6);
  peer.channel = channel;
  peer.encrypt = false;
  peer.ifidx = WIFI_IF_STA;
  esp_now_mod_peer(&peer);

  if (piPeerKnown) {
    memcpy(peer.peer_addr, piMac, 6);
    esp_now_mod_peer(&peer);
  }
  Serial.printf("ESP-NOW channel set to %u\n", channel);
  return true;
}

uint8_t espNowNode::scanApChannel(const char *ssid) {
  if (ssid == NULL || ssid[0] == '\0') {
    return 0;
  }
  int n = WiFi.scanNetworks(/*async=*/false, /*show_hidden=*/false);
  int bestRssi = -999;
  uint8_t bestCh = 0;
  for (int i = 0; i < n; i++) {
    if (WiFi.SSID(i) == ssid) {
      int32_t ch = WiFi.channel(i);
      int32_t rssi = WiFi.RSSI(i);
      if (ch >= 1 && ch <= 14 && rssi > bestRssi) {
        bestRssi = rssi;
        bestCh = (uint8_t)ch;
      }
    }
  }
  WiFi.scanDelete();
  return bestCh;
}

bool espNowNode::scanChannelsForPi(uint16_t dwellMs) {
  unsigned long prevHeard = lastPiHeardMs;
  for (uint8_t ch = 1; ch <= 13; ch++) {
    setChannel(ch);
    unsigned long start = millis();
    while (millis() - start < dwellMs) {
      if (lastPiHeardMs != prevHeard || piPeerPending) {
        Serial.printf("Found Pi on channel %u\n", ch);
        return true;
      }
      delay(20);
    }
  }
  return false;
}

bool espNowNode::begin(uint8_t ch) {
  channel = (ch >= 1 && ch <= 14) ? ch : 1;
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();

  esp_err_t chErr = esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
  if (chErr != ESP_OK) {
    Serial.printf("esp_wifi_set_channel failed: %d\n", (int)chErr);
  }

  esp_err_t macErr = esp_read_mac(staMac, ESP_MAC_WIFI_STA);
  Serial.print("This node: ");
  Serial.print(chipName());
  Serial.print("  MAC: ");
  if (macErr == ESP_OK) {
    printMacForLog(staMac, shortLabel(chipName()));
    Serial.println();
  } else {
    Serial.printf("esp_read_mac failed: %d\n", (int)macErr);
  }

  if (esp_now_init() != ESP_OK) {
    Serial.println("esp_now_init failed");
    return false;
  }
  esp_now_register_recv_cb(
      (esp_now_recv_cb_t)&espNowNode::onDataRecv);

  esp_now_peer_info_t peer = {};
  memcpy(peer.peer_addr, BROADCAST_MAC, 6);
  peer.channel = channel;
  peer.encrypt = false;
  peer.ifidx = WIFI_IF_STA;
  if (esp_now_add_peer(&peer) != ESP_OK) {
    Serial.println("esp_now_add_peer (broadcast) failed");
    return false;
  }

  lastPiHeardMs = millis();
  Serial.printf("ESP-NOW node ready (channel %u%s)\n",
                channel, pskEnabled ? ", encrypted" : "");
  return true;
}

bool espNowNode::beginFollowAP(const char *ssid, uint8_t fallbackChannel,
                               uint32_t rescanMs) {
  followApMode = true;
  scanPiMode = false;
  rescanTimeoutMs = rescanMs;
  if (ssid != NULL) {
    strncpy(followSsid, ssid, sizeof(followSsid) - 1);
    followSsid[sizeof(followSsid) - 1] = '\0';
  }
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  uint8_t found = scanApChannel(followSsid);
  uint8_t initialCh = (found != 0) ? found : fallbackChannel;
  if (found != 0) {
    Serial.printf("AP '%s' found on channel %u\n", followSsid, found);
  } else {
    Serial.printf("AP '%s' not found; falling back to channel %u\n",
                  followSsid, initialCh);
  }
  return begin(initialCh);
}

bool espNowNode::beginScanForPi(uint16_t dwellMs, uint8_t fallbackChannel,
                                uint32_t rescanMs) {
  followApMode = false;
  scanPiMode = true;
  scanDwellMs = dwellMs;
  rescanTimeoutMs = rescanMs;
  if (!begin(fallbackChannel)) {
    return false;
  }
  if (!scanChannelsForPi(dwellMs)) {
    Serial.printf("Pi not heard during scan; staying on channel %u\n",
                  fallbackChannel);
    setChannel(fallbackChannel);
  }
  return true;
}

void espNowNode::loop() {
  // Add the Pi as a unicast peer once its MAC was learned.
  // The receive callback only records the MAC; esp_now_add_peer
  // is called here, where it is safe.
  if (piPeerPending) {
    piPeerPending = false;
    if (piPeerKnown && memcmp(piMac, pendingPiMac, 6) != 0) {
      esp_now_del_peer(piMac);
    }
    esp_now_peer_info_t peer = {};
    memcpy(peer.peer_addr, pendingPiMac, 6);
    peer.channel = channel;
    peer.encrypt = false;
    peer.ifidx = WIFI_IF_STA;
    esp_err_t err = esp_now_add_peer(&peer);
    if (err == ESP_OK || err == ESP_ERR_ESPNOW_EXIST) {
      memcpy(piMac, pendingPiMac, 6);
      piPeerKnown = true;
      Serial.print("Pi peer added: ");
      printMacForLog(piMac, "pi");
      Serial.println();
    } else {
      Serial.printf("esp_now_add_peer (Pi) failed: %d\n", (int)err);
    }
  }

  // Re-sync channel if silent beyond rescanTimeoutMs.
  if (rescanTimeoutMs > 0 &&
      (millis() - lastPiHeardMs) >= rescanTimeoutMs) {
    lastPiHeardMs = millis();
    if (followApMode && followSsid[0] != '\0') {
      uint8_t ch = scanApChannel(followSsid);
      if (ch != 0 && ch != channel) {
        Serial.printf("AP '%s' moved to channel %u\n", followSsid, ch);
        setChannel(ch);
      }
    } else if (scanPiMode) {
      scanChannelsForPi(scanDwellMs);
    }
  }
}

bool espNowNode::sendRaw(const uint8_t *dstMac, const uint8_t *data, size_t len) {
  if (!pskEnabled) {
    esp_err_t err = esp_now_send(dstMac, data, len);
    if (err != ESP_OK) {
      Serial.printf("esp_now_send failed: %d\n", (int)err);
      return false;
    }
    return true;
  }
  if (len > sizeof(txSealBuf) - RPINOW_CRYPTO_OVERHEAD) {
    Serial.printf("sendRaw: payload too long (%u > %u)\n",
                  (unsigned)len,
                  (unsigned)(sizeof(txSealBuf) - RPINOW_CRYPTO_OVERHEAD));
    return false;
  }
  size_t outLen = 0;
  if (!sealPayload(data, len, txSealBuf, &outLen)) {
    return false;
  }
  esp_err_t err = esp_now_send(dstMac, txSealBuf, outLen);
  if (err != ESP_OK) {
    Serial.printf("esp_now_send (encrypted, len=%u) failed: %d\n",
                  (unsigned)outLen, (int)err);
    return false;
  }
  return true;
}

bool espNowNode::sendBroadcast(const uint8_t *data, size_t len) {
  return sendRaw(BROADCAST_MAC, data, len);
}

bool espNowNode::sendBroadcast(const char *msg) {
  return sendBroadcast((const uint8_t *)msg, strlen(msg));
}

bool espNowNode::sendPi(const uint8_t *data, size_t len) {
  if (!piPeerKnown) {
    return false;
  }
  return sendRaw(piMac, data, len);
}

bool espNowNode::sendPi(const char *msg) {
  return sendPi((const uint8_t *)msg, strlen(msg));
}

void espNowNode::onDataRecv(const void *info, const uint8_t *data, int len) {
  if (instance == NULL) {
    return;
  }
  const esp_now_recv_info_t *recvInfo = (const esp_now_recv_info_t *)info;
  instance->handleRecv(recvInfo->src_addr, data, len);
}

void espNowNode::handleRecv(const uint8_t *srcMac,
                            const uint8_t *data, int len) {
  const uint8_t *msgData = data;
  int msgLen = len;

  if (pskEnabled) {
    size_t ptLen = 0;
    if (len > (int)sizeof(rxPtBuf)) {
      Serial.printf("handleRecv: encrypted frame too large (%d)\n", len);
      return;
    }
    if (!openPayload(srcMac, data, (size_t)len, rxPtBuf, &ptLen)) {
      return;  // reject unencrypted, tampered, or replayed frames
    }
    msgData = rxPtBuf;
    msgLen = (int)ptLen;
  }

  Serial.print("RX from ");
  char name[24];
  payloadName(msgData, msgLen, name, sizeof(name));
  printMacForLog(srcMac, shortLabel(name));
  Serial.print(": ");
  for (int i = 0; i < msgLen; i++) {
    char c = (char)msgData[i];
    Serial.print((c >= 0x20 && c <= 0x7E) ? c : '.');
  }
  Serial.println();

  // Learn the Pi's MAC from its broadcast hello.
  if (strcmp(name, "pi") == 0) {
    lastPiHeardMs = millis();
    if (!piPeerKnown || memcmp(piMac, srcMac, 6) != 0) {
      memcpy(pendingPiMac, srcMac, 6);
      piPeerPending = true;
    }
  }

  if (userCb != NULL) {
    userCb(srcMac, msgData, msgLen);
  }
}
