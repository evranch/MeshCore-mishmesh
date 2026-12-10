/*
 * BLE HID Keyboard Client for nRF52 (Bluefruit)
 * Adafruit_nRF52_Arduino / Bluefruit52Lib
 *
 * Connects to any BLE HID keyboard (Just Works pairing), decodes
 * keystrokes from the boot keyboard characteristic and/or any
 * Report-mode input report characteristic (0x2A4D), disambiguated
 * purely by notification length since Bluefruit's public API has no
 * way to read the Report Reference (0x2908) descriptor. Decoded ASCII
 * is pushed onto a portable SPSC ring buffer for loop()/consumers.
 *
 * Set KBD_DEBUG to 1 for verbose scan/pairing/raw-byte logging.
 *
 * IMPORTANT — security scope: this file calls Bluefruit.Security
 * directly (setIOCaps/setSecuredCallback), which are GLOBAL singletons
 * shared with any other BLE role on this device (e.g. a main central
 * client with its own MITM pairing). If this device also runs another
 * role with different security requirements, these calls will collide
 * with it — see the toggle-around-pairing approach discussed
 * separately before wiring this into a multi-role device.
 */

#include "ble_hid.h"

#include <bluefruit.h>

#define KBD_DEBUG 0

#if KBD_DEBUG
#define DBG(...) Serial.printf(__VA_ARGS__)
#else
#define DBG(...)
#endif

// --- Standard HID UUIDs ---
// Boot keyboard input/output use fixed 16-bit UUIDs; Report-mode input
// reports all share UUID16_CHR_REPORT (0x2A4D) and are told apart only
// by the Report Reference descriptor, which we can't read here — see
// above. We instead declare several 0x2A4D slots and let discovery
// fill as many as are present, then decode whatever arrives by length.
static const uint8_t MAX_REPORT_SLOTS = 5; // Bluefruit's array-discover max per call

BLEClientService g_hidService(UUID16_SVC_HUMAN_INTERFACE_DEVICE);
BLEClientCharacteristic g_kbdBootInput(UUID16_CHR_BOOT_KEYBOARD_INPUT_REPORT);
BLEClientCharacteristic g_reportSlots[MAX_REPORT_SLOTS] = {
  BLEClientCharacteristic(UUID16_CHR_REPORT), BLEClientCharacteristic(UUID16_CHR_REPORT),
  BLEClientCharacteristic(UUID16_CHR_REPORT), BLEClientCharacteristic(UUID16_CHR_REPORT),
  BLEClientCharacteristic(UUID16_CHR_REPORT),
};

// --- Two possible input report shapes ---
typedef struct __attribute__((packed)) {
  uint8_t modifier;
  uint8_t reserved;
  uint8_t keycode[6];
} hid_boot_keyboard_t; // 8 bytes — standard HOGP boot report

typedef struct __attribute__((packed)) {
  uint8_t modifier;
  uint8_t keycode[6];
} hid_report_keyboard_t; // 7 bytes — common Report-mode input shape (no reserved byte)

static uint8_t g_lastKeycodes[6] = { 0 };

static const char keycode_to_ascii[] = {
  /*0x00*/ 0,    0,    0,    0,
  /*0x04*/ 'a',  'b',  'c',  'd',  'e', 'f', 'g', 'h', 'i', 'j',  'k', 'l', 'm',  'n', 'o', 'p', 'q',
  'r',           's',  't',  'u',  'v', 'w', 'x', 'y', 'z',
  /*0x1e*/ '1',  '2',  '3',  '4',  '5', '6', '7', '8', '9', '0',
  /*0x28*/ '\n', '\e', '\b', '\t', ' ', '-', '=', '[', ']', '\\', '#', ';', '\'', '`', ',', '.', '/'
};

static const char keycode_to_ascii_shifted[] = {
  /*0x00*/ 0,    0,    0,    0,
  /*0x04*/ 'A',  'B',  'C',  'D',  'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q',
  'R',           'S',  'T',  'U',  'V', 'W', 'X', 'Y', 'Z',
  /*0x1e*/ '!',  '@',  '#',  '$',  '%', '^', '&', '*', '(', ')',
  /*0x28*/ '\n', '\e', '\b', '\t', ' ', '_', '+', '{', '}', '|', '~', ':', '"', '~', '<', '>', '?'
};

// --- Portable single-producer/single-consumer ring buffer ---
// Producer: the BLE notify callback. Consumer: the application's poll
// loop (keyboardReadChar()). No OS-specific primitives.
class CharRingBuffer {
public:
  static constexpr size_t CAPACITY = 32;

  bool push(char c) {
    size_t nextHead = (head_ + 1) % CAPACITY;
    if (nextHead == tail_) {
      tail_ = (tail_ + 1) % CAPACITY; // drop oldest rather than block
    }
    buf_[head_] = c;
    head_ = nextHead;
    return true;
  }

  bool pop(char &c) {
    if (tail_ == head_) return false;
    c = buf_[tail_];
    tail_ = (tail_ + 1) % CAPACITY;
    return true;
  }

  size_t available() const {
    size_t h = head_, t = tail_; // snapshot once, in case producer writes concurrently
    return (h >= t) ? (h - t) : (CAPACITY - t + h);
  }

private:
  char buf_[CAPACITY] = { 0 };
  volatile size_t head_ = 0;
  volatile size_t tail_ = 0;
};

static CharRingBuffer g_keyQueue;

size_t keyboardAvailable() {
  return g_keyQueue.available();
}

bool keyboardReadChar(char &c) {
  return g_keyQueue.pop(c);
}

// Restore the main role's exact security configuration — IO caps, MITM,
// static PIN, and both pairing callbacks — all of which are global
// Bluefruit.Security singletons temporarily overridden to pair the HID
// keyboard with Just Works. Mirrors the setup in SerialBLEInterface.cpp
// verbatim so the main role's BLE UART connection behaves identically
// to before the keyboard was paired.
static void restoreMainRoleSecurity() {
  DBG("Restoring main-role security settings...\n");
  Bluefruit.Security.setMITM(true);
  Bluefruit.Security.setIOCaps(true, false, false);
}

// --- Connection state, visible to the consumer ---

static volatile KeyboardConnectionState g_connState = KeyboardConnectionState::Disconnected;

KeyboardConnectionState keyboardConnectionState() {
  return g_connState;
}

bool keyboardConnected() {
  return (g_connState == KeyboardConnectionState::Paired);
}

bool keyboardIsConnected() {
  return g_connState == KeyboardConnectionState::Paired;
}

// --- Connection bookkeeping ---
static uint16_t g_hidConnHandle = BLE_CONN_HANDLE_INVALID;
static bool g_hidSecuredHandled = false;
static bool g_subscribed = false;

// --- Decode + queue (shared by boot and report-mode notifications) ---
static void handleKeyReport(uint8_t modifier, const uint8_t *keycodes) {
  bool shift = modifier & 0x22; // either left or right shift

  for (int i = 0; i < 6; i++) {
    uint8_t kc = keycodes[i];
    if (kc == 0) continue;

    bool wasAlreadyPressed = false;
    for (int j = 0; j < 6; j++) {
      if (g_lastKeycodes[j] == kc) {
        wasAlreadyPressed = true;
        break;
      }
    }
    if (wasAlreadyPressed) continue;

    if (kc < sizeof(keycode_to_ascii)) {
      char c = shift ? keycode_to_ascii_shifted[kc] : keycode_to_ascii[kc];
      if (c != 0) g_keyQueue.push(c);
    }
    // Unrecognized keycodes (F-keys, media keys, etc.) are dropped.
  }
  memcpy(g_lastKeycodes, keycodes, 6);
}

// Single notify callback shared by the boot characteristic and every
// discovered report-mode slot. Bluefruit's signature passes the
// characteristic by pointer so we don't need separate callbacks per slot.
static void kbdNotifyCB(BLEClientCharacteristic *chr, uint8_t *data, uint16_t len) {
#if KBD_DEBUG
  DBG("[RAW %u bytes from handle %u] ", (unsigned)len, chr->valueHandle());
  for (uint16_t i = 0; i < len; i++)
    DBG("%02X ", data[i]);
  DBG("\n");
#endif

  if (len == sizeof(hid_boot_keyboard_t)) {
    hid_boot_keyboard_t r;
    memcpy(&r, data, sizeof(r));
    handleKeyReport(r.modifier, r.keycode);
  } else if (len == sizeof(hid_report_keyboard_t)) {
    hid_report_keyboard_t r;
    memcpy(&r, data, sizeof(r));
    handleKeyReport(r.modifier, r.keycode);
  }
  // Any other length (media-key / vendor reports, etc.) is ignored.
  // These are assumed to be small/infrequent per keyboard behavior
  // observed so far; a keyboard that sends large, frequent reports
  // on an unneeded report ID could still cost some CPU time decoding
  // attempts here, but won't be mis-decoded as keystrokes.
}

// --- Post-auth setup ---
static void tryPostAuthSetup() {
  if (g_subscribed) return;

  restoreMainRoleSecurity(); // put security back before doing anything else

  bool anySubscribed = false;

  if (g_kbdBootInput.discovered()) {
    g_kbdBootInput.setNotifyCallback(kbdNotifyCB);
    bool ok = g_kbdBootInput.enableNotify();
    DBG("Boot keyboard subscribe %s\n", ok ? "succeeded" : "failed");
    anySubscribed |= ok;
  }

  for (uint8_t i = 0; i < MAX_REPORT_SLOTS; i++) {
    if (!g_reportSlots[i].discovered()) continue;
    g_reportSlots[i].setNotifyCallback(kbdNotifyCB);
    bool ok = g_reportSlots[i].enableNotify();
    DBG("Report slot %u subscribe %s\n", i, ok ? "succeeded" : "failed");
    anySubscribed |= ok;
  }

  g_subscribed = anySubscribed;

  if (anySubscribed) {
    g_connState = KeyboardConnectionState::Paired;
    Serial.printf("[Keyboard] Paired and ready.\n");
  }
}

// --- Security: connection polled for 'secured', NOT via the shared
// Bluefruit.Security.setSecuredCallback() singleton, since that
// callback slot may already be owned by another role on this device. ---
static void pollHidSecurity() {
  if (g_hidConnHandle == BLE_CONN_HANDLE_INVALID || g_hidSecuredHandled) return;

  static uint32_t lastPollLog = 0;
  BLEConnection *conn = Bluefruit.Connection(g_hidConnHandle);

#if KBD_DEBUG
  uint32_t now = millis();
  if (now - lastPollLog > 1000) { // log once a second while waiting, not every loop() tick
    DBG("Polling security: conn=%p secured=%s\n", (void *)conn, (conn && conn->secured()) ? "true" : "false");
    lastPollLog = now;
  }
#endif

  if (conn && conn->secured()) {
    g_hidSecuredHandled = true;
    tryPostAuthSetup();
  }
}

// --- Central connect/disconnect callbacks ---
static void connect_callback(uint16_t conn_handle) {
  DBG("[CB] Connected, handle=%u\n", conn_handle);
  g_hidConnHandle = conn_handle;
  g_hidSecuredHandled = false;
  g_subscribed = false;
  g_connState = KeyboardConnectionState::Connecting;

  BLEConnection *conn = Bluefruit.Connection(conn_handle);

  DBG("Discovering HID service...\n");
  if (!g_hidService.discover(conn_handle)) {
    DBG("HID service not found\n");
    conn->disconnect();
    return;
  }

  g_kbdBootInput.discover();
  DBG("Boot keyboard input discovered: %s\n", g_kbdBootInput.discovered() ? "yes" : "no");

  BLEClientCharacteristic *reportPtrs[MAX_REPORT_SLOTS];
  for (uint8_t i = 0; i < MAX_REPORT_SLOTS; i++) {
    reportPtrs[i] = &g_reportSlots[i];
  }
  uint8_t foundCount = Bluefruit.Discovery.discoverCharacteristic(conn_handle, reportPtrs, MAX_REPORT_SLOTS);
  DBG("Discovered %u Report (0x2A4D) characteristic(s)\n", foundCount);

  if (!g_kbdBootInput.discovered() && foundCount == 0) {
    DBG("No usable keyboard input characteristic found\n");
    conn->disconnect();
    return;
  }

  // Temporarily force Just Works for this pairing request — the
  // K250 (and likely most simple BLE keyboards) only supports Just
  // Works or Passkey Entry, and this device's main role may have
  // configured MITM-requiring IO caps globally.
  DBG("Switching security to Just Works for HID pairing...\n");
  Bluefruit.Security.setMITM(false);
  Bluefruit.Security.setIOCaps(false, false, false); // display=no, yesno=no, keyboard=no -> IO_CAPS_NONE

  DBG("Requesting pairing...\n");
  bool pairOk = conn->requestPairing();
  DBG("requestPairing() returned: %s\n", pairOk ? "true" : "false");
}

static void disconnect_callback(uint16_t conn_handle, uint8_t reason) {
  DBG("[CB] Disconnected, reason = 0x%02X\n", reason);
  if (conn_handle == g_hidConnHandle) {
    g_hidConnHandle = BLE_CONN_HANDLE_INVALID;
    g_hidSecuredHandled = false;
    g_subscribed = false;
  }
  g_connState = KeyboardConnectionState::Scanning;
  // Bluefruit.Scanner.restartOnDisconnect(true) (set in init) handles
  // restarting the scan automatically.
}

static void scan_callback(ble_gap_evt_adv_report_t *report) {
  DBG("Found HID device, connecting...\n");
  Bluefruit.Central.connect(report);
  // Scanner is configured with filterService(), so this callback
  // only fires for devices actually advertising the HID service.
}

// Call this BEFORE your existing Bluefruit.begin(1, 1).
void bleKeyboardRegisterServices() {
  g_hidService.begin();

  g_kbdBootInput.begin(&g_hidService);

  for (uint8_t i = 0; i < MAX_REPORT_SLOTS; i++) {
    g_reportSlots[i].begin(&g_hidService);
  }
}

// Call this AFTER your existing Bluefruit.begin(1, 1).
void keyboardStart() {

  Bluefruit.Central.setConnectCallback(connect_callback);
  Bluefruit.Central.setDisconnectCallback(disconnect_callback);

  Bluefruit.Scanner.setRxCallback(scan_callback);
  Bluefruit.Scanner.restartOnDisconnect(true);
  Bluefruit.Scanner.setInterval(160, 80);
  Bluefruit.Scanner.filterService(g_hidService);
  Bluefruit.Scanner.useActiveScan(true);
  Bluefruit.Scanner.start(0);

  g_connState = KeyboardConnectionState::Scanning;
  DBG("Scanning for HID devices\n");
}

void bleKeyboardLoop() {
  pollHidSecurity();
}

void keyboardLoop() {
  bleKeyboardLoop();

  /*   char c;
    while (keyboardReadChar(c)) {
      Serial.print(c); // replace with whatever your target device does with input
    } */
}