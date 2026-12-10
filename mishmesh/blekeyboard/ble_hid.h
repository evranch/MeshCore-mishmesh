#pragma once
#include <stddef.h>

enum class KeyboardConnectionState { Disconnected, Scanning, Connecting, Paired };

void bleKeyboardRegisterServices();
void keyboardStart();
void keyboardLoop();
bool keyboardReadChar(char &c);
KeyboardConnectionState keyboardConnectionState();
bool keyboardConnected();
size_t keyboardAvailable();