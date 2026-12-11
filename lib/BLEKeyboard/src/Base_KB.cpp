#include "Base_KB.h"

// --- Decode + queue ---
void BaseKeyboard::handleKeyReport(uint8_t modifier, const uint8_t *keycodes)
{
    bool shift = modifier & 0x22; // either left or right shift

    for (int i = 0; i < 6; i++)
    {
        uint8_t kc = keycodes[i];
        if (kc == 0)
            continue;

        bool wasAlreadyPressed = false;
        for (int j = 0; j < 6; j++)
        {
            if (g_lastKeycodes[j] == kc)
            {
                wasAlreadyPressed = true;
                break;
            }
        }
        if (wasAlreadyPressed)
            continue;

        if (kc < sizeof(keycode_to_ascii))
        {
            char c = shift ? keycode_to_ascii_shifted[kc] : keycode_to_ascii[kc];
            if (c != 0)
                g_keyQueue.push(c);
        }
        // Unrecognized keycodes (F-keys, media keys, etc.) are silently
        // dropped for now
    }
    memcpy(g_lastKeycodes, keycodes, 6);
}

size_t BaseKeyboard::available()
{
    return g_keyQueue.available();
}

bool BaseKeyboard::readChar(char &c)
{
    return g_keyQueue.pop(c);
}

bool BaseKeyboard::connected()
{
    return connState == KeyboardConnectionState::Paired;
}