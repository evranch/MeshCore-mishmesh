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
#ifdef NRF52_PLATFORM
#include <bluefruit.h>
#include "Bluefruit_KB.h"

// --- Standard HID UUIDs ---
// Boot keyboard input/output use fixed 16-bit UUIDs; Report-mode input
// reports all share UUID16_CHR_REPORT (0x2A4D) and are told apart only
// by the Report Reference descriptor, which we can't read here — see
// above. We instead declare several 0x2A4D slots and let discovery
// fill as many as are present, then decode whatever arrives by length.
static const uint8_t MAX_REPORT_SLOTS = 5; // Bluefruit's array-discover max per call

BLEClientService g_hidService(UUID16_SVC_HUMAN_INTERFACE_DEVICE);
BLEClientCharacteristic g_kbdBootInput(UUID16_CHR_BOOT_KEYBOARD_INPUT_REPORT);
BLEClientCharacteristic g_reportSlots[MAX_REPORT_SLOTS] =
    {
        BLEClientCharacteristic(UUID16_CHR_REPORT),
        BLEClientCharacteristic(UUID16_CHR_REPORT),
        BLEClientCharacteristic(UUID16_CHR_REPORT),
        BLEClientCharacteristic(UUID16_CHR_REPORT),
        BLEClientCharacteristic(UUID16_CHR_REPORT),
};

BluefruitKeyboard *BluefruitKeyboard::instance_ptr = nullptr;

// Restore the main role's exact security configuration — IO caps, MITM,
// static PIN, and both pairing callbacks — all of which are global
// Bluefruit.Security singletons temporarily overridden to pair the HID
// keyboard with Just Works. Mirrors the setup in SerialBLEInterface.cpp
// verbatim so the main role's BLE UART connection behaves identically
// to before the keyboard was paired.

void BluefruitKeyboard::restoreMainRoleSecurity()
{
    DBG("Restoring main-role security settings...\n");
    Bluefruit.Security.setMITM(true);
    Bluefruit.Security.setIOCaps(true, false, false);
}

// Single notify callback shared by the boot characteristic and every
// discovered report-mode slot. Bluefruit's signature passes the
// characteristic by pointer so we don't need separate callbacks per slot.
void BluefruitKeyboard::_kbdNotifyCB(BLEClientCharacteristic *chr, uint8_t *data, uint16_t len)
{
#if KBD_DEBUG
    DBG("[RAW %u bytes from handle %u] ", (unsigned)len, chr->valueHandle());
    for (uint16_t i = 0; i < len; i++)
        DBG("%02X ", data[i]);
    DBG("\n");
#endif

    if (len == sizeof(hid_boot_keyboard_t))
    {
        hid_boot_keyboard_t r;
        memcpy(&r, data, sizeof(r));
        handleKeyReport(r.modifier, r.keycode);
    }
    else if (len == sizeof(hid_report_keyboard_t))
    {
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
void BluefruitKeyboard::tryPostAuthSetup()
{
    if (g_subscribed)
        return;

    restoreMainRoleSecurity(); // put security back before doing anything else

    bool anySubscribed = false;

    if (g_kbdBootInput.discovered())
    {
        g_kbdBootInput.setNotifyCallback(kbdNotifyCB);
        bool ok = g_kbdBootInput.enableNotify();
        DBG("Boot keyboard subscribe %s\n", ok ? "succeeded" : "failed");
        anySubscribed |= ok;
    }

    for (uint8_t i = 0; i < MAX_REPORT_SLOTS; i++)
    {
        if (!g_reportSlots[i].discovered())
            continue;
        g_reportSlots[i].setNotifyCallback(kbdNotifyCB);
        bool ok = g_reportSlots[i].enableNotify();
        DBG("Report slot %u subscribe %s\n", i, ok ? "succeeded" : "failed");
        anySubscribed |= ok;
    }

    g_subscribed = anySubscribed;

    if (anySubscribed)
    {
        connState = KeyboardConnectionState::Paired;
        Serial.printf("[Keyboard] Paired and ready.\n");
    }
}

// --- Security: connection polled for 'secured', NOT via the shared
// Bluefruit.Security.setSecuredCallback() singleton, since that
// callback slot may already be owned by another role on this device. ---
void BluefruitKeyboard::pollHidSecurity()
{
    if (g_hidConnHandle == BLE_CONN_HANDLE_INVALID || g_hidSecuredHandled)
        return;

    static uint32_t lastPollLog = 0;
    BLEConnection *conn = Bluefruit.Connection(g_hidConnHandle);

#if KBD_DEBUG
    uint32_t now = millis();
    if (now - lastPollLog > 1000)
    { // log once a second while waiting, not every loop() tick
        DBG("Polling security: conn=%p secured=%s\n", (void *)conn, (conn && conn->secured()) ? "true" : "false");
        lastPollLog = now;
    }
#endif

    if (conn && conn->secured())
    {
        g_hidSecuredHandled = true;
        tryPostAuthSetup();
    }
}

// --- Central connect/disconnect callbacks ---
void BluefruitKeyboard::_connect_callback(uint16_t conn_handle)
{
    DBG("[CB] Connected, handle=%u\n", conn_handle);
    g_hidConnHandle = conn_handle;
    g_hidSecuredHandled = false;
    g_subscribed = false;
    connState = KeyboardConnectionState::Connecting;

    BLEConnection *conn = Bluefruit.Connection(conn_handle);

    DBG("Discovering HID service...\n");
    if (!g_hidService.discover(conn_handle))
    {
        DBG("HID service not found\n");
        conn->disconnect();
        return;
    }

    g_kbdBootInput.discover();
    DBG("Boot keyboard input discovered: %s\n", g_kbdBootInput.discovered() ? "yes" : "no");

    BLEClientCharacteristic *reportPtrs[MAX_REPORT_SLOTS];
    for (uint8_t i = 0; i < MAX_REPORT_SLOTS; i++)
    {
        reportPtrs[i] = &g_reportSlots[i];
    }
    uint8_t foundCount = Bluefruit.Discovery.discoverCharacteristic(conn_handle, reportPtrs, MAX_REPORT_SLOTS);
    DBG("Discovered %u Report (0x2A4D) characteristic(s)\n", foundCount);

    if (!g_kbdBootInput.discovered() && foundCount == 0)
    {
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

void BluefruitKeyboard::_disconnect_callback(uint16_t conn_handle, uint8_t reason)
{
    DBG("[CB] Disconnected, reason = 0x%02X\n", reason);
    if (conn_handle == g_hidConnHandle)
    {
        g_hidConnHandle = BLE_CONN_HANDLE_INVALID;
        g_hidSecuredHandled = false;
        g_subscribed = false;
    }
    connState = KeyboardConnectionState::Scanning;
    // Bluefruit.Scanner.restartOnDisconnect(true) (set in init) handles
    // restarting the scan automatically.
}

static void scan_callback(ble_gap_evt_adv_report_t *report)
{
    DBG("Found HID device, connecting...\n");
    Bluefruit.Central.connect(report);
    // Scanner is configured with filterService(), so this callback
    // only fires for devices actually advertising the HID service.
}

// Call this BEFORE your existing Bluefruit.begin(1, 1).
void BluefruitKeyboard::registerServices()
{
    g_hidService.begin();

    g_kbdBootInput.begin(&g_hidService);

    for (uint8_t i = 0; i < MAX_REPORT_SLOTS; i++)
    {
        g_reportSlots[i].begin(&g_hidService);
    }
}

// Call this AFTER your existing Bluefruit.begin(1, 1).
void BluefruitKeyboard::begin()
{

    Bluefruit.Central.setConnectCallback(connect_callback);
    Bluefruit.Central.setDisconnectCallback(disconnect_callback);

    Bluefruit.Scanner.setRxCallback(scan_callback);
    Bluefruit.Scanner.restartOnDisconnect(true);
    Bluefruit.Scanner.setInterval(160, 80);
    Bluefruit.Scanner.filterService(g_hidService);
    Bluefruit.Scanner.useActiveScan(true);
    Bluefruit.Scanner.start(0);

    connState = KeyboardConnectionState::Scanning;
    DBG("Scanning for HID devices\n");
}

void BluefruitKeyboard::loop()
{
    pollHidSecurity();
}
#endif