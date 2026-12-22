#pragma once

#include <helpers/ui/ObserverUITask.h>

// Observer UI for text displays: the upstream server screens plus the observer
// setup-portal screen, network address and runtime display settings.
//
// Sonar replaces only the HOME screen (rflab.io brand block + live Sonar status), through
// the subclass hooks ObserverUITask provides, so the boot, power-off and setup-portal
// screens stay exactly upstream's. Implemented in SonarHome.cpp.
class UITask : public ObserverUITask {
#ifdef WITH_MQTT_BRIDGE
  // TX/hr is a RATE, and the radio only offers a counter that climbs from boot. Sampling
  // that counter into a ring and differencing the ends is what turns one into the other.
  // 13 samples at 5-minute spacing spans a full hour; the rate is scaled by the real
  // elapsed span, so it is honest during the first hour instead of reading low.
  static const int TX_SAMPLES = 13;
  static const unsigned long TX_SAMPLE_MS = 5UL * 60UL * 1000UL;
  uint32_t _tx_ring[TX_SAMPLES] = {0};
  unsigned long _tx_ring_at[TX_SAMPLES] = {0};
  int _tx_head = 0;             // newest slot
  int _tx_filled = 0;           // how many slots hold a real sample
  unsigned long _tx_next_sample = 0;
  void sampleTxCounter();
  bool txPerHour(uint32_t* out) const;

protected:
  void renderHome() override;
#ifdef DISPLAY_REDRAW_ON_CHANGE
  uint32_t homeSignature(uint32_t signature) override;
#endif
#endif

public:
  UITask(mesh::MainBoard* board, DisplayDriver* display) : ObserverUITask(board, display) { }
#ifdef WITH_MQTT_BRIDGE
  void loop() override {
    sampleTxCounter();   // independent of the screen being on
    ObserverUITask::loop();
  }
#endif
};
