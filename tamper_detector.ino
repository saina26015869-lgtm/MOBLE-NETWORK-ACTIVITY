// Mobile Device Interface Tampering Detection System
// ESP32-S3 N16R8 + MPU6050 (raw I2C, no library needed)
// Wiring: MPU6050 VCC->3V3, GND->GND, SDA->GPIO8, SCL->GPIO9
// Serial commands (115200): T<epoch> set time | R recalibrate | A arm/disarm | D dump evidence | C clear log

#include <Wire.h>
#include <LittleFS.h>
#include "mbedtls/sha256.h"

#define SDA_PIN 8
#define SCL_PIN 9
#define MPU_ADDR 0x69   // AD0 pin high on this module (use 0x68 if AD0 is low/unconnected)

const float ACC_LSB = 8192.0;   // +-4g
const float GYR_LSB = 65.5;     // +-500 dps
const float MOTION_G = 0.20;    // deviation from baseline magnitude (g)
const float GYRO_DPS = 30.0;    // angular rate threshold
const float TILT_DEG = 12.0;    // tilt vs calibrated orientation
const uint32_t COOLDOWN_MS = 1000;

float bx, by, bz;               // baseline gravity vector (g)
float gox, goy, goz;            // gyro offsets
bool armed = true;
uint32_t seq = 0, lastEvent = 0, syncMs = 0, tiltStart = 0;
uint32_t epochBase = 0;
String prevHash = "0000000000000000000000000000000000000000000000000000000000000000";

void mpuWrite(uint8_t r, uint8_t v) {
  Wire.beginTransmission(MPU_ADDR); Wire.write(r); Wire.write(v); Wire.endTransmission();
}

bool readMPU(float &ax, float &ay, float &az, float &gx, float &gy, float &gz) {
  Wire.beginTransmission(MPU_ADDR); Wire.write(0x3B);
  if (Wire.endTransmission(false) != 0) return false;
  if (Wire.requestFrom(MPU_ADDR, 14) != 14) return false;
  int16_t v[7];
  for (int i = 0; i < 7; i++) { v[i] = (Wire.read() << 8) | Wire.read(); }
  ax = v[0] / ACC_LSB; ay = v[1] / ACC_LSB; az = v[2] / ACC_LSB;
  gx = v[4] / GYR_LSB - gox; gy = v[5] / GYR_LSB - goy; gz = v[6] / GYR_LSB - goz;
  return true;
}

void calibrate() {
  float sx = 0, sy = 0, sz = 0, tx = 0, ty = 0, tz = 0;
  gox = goy = goz = 0;
  const int N = 200;
  for (int i = 0; i < N; i++) {
    float ax, ay, az, gx, gy, gz;
    int tries = 0;
    while (!readMPU(ax, ay, az, gx, gy, gz)) {
      delay(5);
      if (++tries > 200) {
        Serial.println("# ERROR: MPU6050 not responding - check wiring (SDA=GPIO8, SCL=GPIO9, VCC=3V3, GND) then press RST");
        Serial.println("# Scanning I2C bus...");
        int found = 0;
        for (uint8_t a = 1; a < 127; a++) {
          Wire.beginTransmission(a);
          if (Wire.endTransmission() == 0) { Serial.printf("#   device at 0x%02X\n", a); found++; }
        }
        if (!found) Serial.println("#   no I2C devices found");
        tries = 0;
        delay(3000);
      }
    }
    sx += ax; sy += ay; sz += az; tx += gx; ty += gy; tz += gz;
    delay(10);
  }
  bx = sx / N; by = sy / N; bz = sz / N;
  gox = tx / N; goy = ty / N; goz = tz / N;
  Serial.printf("# CALIBRATED baseline=%.3f,%.3f,%.3f gyro_off=%.2f,%.2f,%.2f\n", bx, by, bz, gox, goy, goz);
}

String sha256hex(const String &s) {
  uint8_t out[32];
  mbedtls_sha256_context c;
  mbedtls_sha256_init(&c);
  mbedtls_sha256_starts(&c, 0);
  mbedtls_sha256_update(&c, (const unsigned char *)s.c_str(), s.length());
  mbedtls_sha256_finish(&c, out);
  mbedtls_sha256_free(&c);
  char hex[65];
  for (int i = 0; i < 32; i++) sprintf(hex + i * 2, "%02x", out[i]);
  return String(hex);
}

uint32_t nowEpoch() { return epochBase ? epochBase + (millis() - syncMs) / 1000 : 0; }

void logEvent(const char *type, float ax, float ay, float az, float gmag, float tilt) {
  char buf[200];
  snprintf(buf, sizeof(buf), "E,%lu,%lu,%lu,%s,%.3f,%.3f,%.3f,%.2f,%.2f,%s",
           (unsigned long)seq++, (unsigned long)millis(), (unsigned long)nowEpoch(), type,
           ax, ay, az, gmag, tilt, prevHash.c_str());
  String payload(buf);
  String h = sha256hex(payload);
  prevHash = h;
  String line = payload + "," + h;
  Serial.println(line);
  File f = LittleFS.open("/evidence.csv", FILE_APPEND);
  if (f) { f.println(line); f.close(); }
}

void restoreChain() {   // continue hash chain across reboots
  File f = LittleFS.open("/evidence.csv", FILE_READ);
  if (!f) return;
  String last;
  while (f.available()) { String l = f.readStringUntil('\n'); l.trim(); if (l.length()) last = l; }
  f.close();
  int i = last.lastIndexOf(',');
  if (i > 0) { prevHash = last.substring(i + 1); }
  // seq = field 1
  int a = last.indexOf(','), b = last.indexOf(',', a + 1);
  if (a > 0 && b > a) seq = last.substring(a + 1, b).toInt() + 1;
}

void handleSerial() {
  if (!Serial.available()) return;
  String cmd = Serial.readStringUntil('\n'); cmd.trim();
  if (cmd.length() == 0) return;
  char c = cmd[0];
  if (c == 'T') { epochBase = cmd.substring(1).toInt(); syncMs = millis(); Serial.println("# TIME SYNCED"); }
  else if (c == 'R') { calibrate(); logEvent("RECALIBRATE", bx, by, bz, 0, 0); }
  else if (c == 'A') { armed = !armed; logEvent(armed ? "ARMED" : "DISARMED", bx, by, bz, 0, 0); }
  else if (c == 'D') {
    File f = LittleFS.open("/evidence.csv", FILE_READ);
    Serial.println("# DUMP START");
    while (f && f.available()) Serial.write(f.read());
    Serial.println("# DUMP END");
    if (f) f.close();
  }
  else if (c == 'C') { LittleFS.remove("/evidence.csv"); seq = 0; prevHash = "0000000000000000000000000000000000000000000000000000000000000000"; Serial.println("# LOG CLEARED"); }
}

void setup() {
  Serial.begin(115200);
  delay(1500);
  Wire.begin(SDA_PIN, SCL_PIN);
  Wire.setClock(400000);
  mpuWrite(0x6B, 0x00);   // wake
  mpuWrite(0x1C, 0x08);   // accel +-4g
  mpuWrite(0x1B, 0x08);   // gyro +-500 dps
  mpuWrite(0x1A, 0x03);   // DLPF ~44Hz
  LittleFS.begin(true);
  restoreChain();
  Serial.println("# Tamper detector starting - keep device still for calibration");
  calibrate();
  logEvent("BOOT", bx, by, bz, 0, 0);
}

void loop() {
  handleSerial();
  float ax, ay, az, gx, gy, gz;
  if (!readMPU(ax, ay, az, gx, gy, gz)) {
    static uint32_t lastErr = 0;
    if (millis() - lastErr > 5000) { lastErr = millis(); logEvent("SENSOR_FAULT", 0, 0, 0, 0, 0); }
    delay(20); return;
  }
  float mag = sqrtf(ax * ax + ay * ay + az * az);
  float bmag = sqrtf(bx * bx + by * by + bz * bz);
  float dev = fabsf(mag - bmag);
  float gmag = sqrtf(gx * gx + gy * gy + gz * gz);
  float dot = (ax * bx + ay * by + az * bz) / (mag * bmag + 1e-6f);
  dot = constrain(dot, -1.0f, 1.0f);
  float tilt = acosf(dot) * 57.2958f;

  if (armed && millis() - lastEvent > COOLDOWN_MS) {
    if (dev > MOTION_G || gmag > GYRO_DPS) {
      logEvent("MOTION", ax, ay, az, gmag, tilt); lastEvent = millis();
    } else if (tilt > TILT_DEG) {
      if (!tiltStart) tiltStart = millis();
      if (millis() - tiltStart > 300) { logEvent("TILT", ax, ay, az, gmag, tilt); lastEvent = millis(); tiltStart = 0; }
    } else tiltStart = 0;
  }
  delay(20);   // ~50 Hz
}
