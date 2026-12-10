#pragma once
#include <Arduino.h>

enum class KeyboardConnectionState { Disconnected, Scanning, Connecting, Paired };

void bleKeyboardRegisterServices();
void keyboardStart();
void keyboardLoop();
bool keyboardReadChar(char &c);
KeyboardConnectionState keyboardConnectionState();