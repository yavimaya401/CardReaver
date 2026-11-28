# Native ESP32-S3 EAPOL RX counter lab

This is an isolated Arduino/PlatformIO proof of concept for passive, bounded EAPOL observation. It is not wired into the production firmware. It has no association or packet transmit calls, does not expose frame bytes or payloads, and prints only per-direction EAPOL counts.

The sketch boots inert. Before building, replace the sample BSSID and channel in `src/main.cpp` with an explicitly authorized lab AP. Start requires an exact canonical uppercase command built from the allowlist, such as `start 02:00:00:00:00:01 6`; alternate case, truncation, embedded NUL, extra text, or another BSSID/channel is rejected. On start it explicitly initializes the ESP Wi-Fi driver with NVS disabled, selects RAM storage and `WIFI_MODE_NULL`, then starts the driver and enables DATA promiscuous RX. It uses a fixed five-second limit; `cancel` stops early. Cleanup disables promiscuous mode, unregisters the callback, stops and deinitializes the driver. A cleanup failure disables further starts until reboot. Only unprotected infrastructure Data/QoS Data to/from that BSSID is examined. Fragmented and A-MSDU traffic is ignored. Unambiguous uplink and downlink counts are reported; distribution-system=0 traffic is ignored.

Build only (no upload): from this directory run `pio run -e native_eapol_rx`. It uses the same pinned `espressif32@6.13.0` package as the main project and the `esp32-s3-devkitc-1` board definition. Do not run `pio run -t upload` as part of this proof of concept.

Physical acceptance requires explicit authorization for the configured BSSID and an independent monitor-mode capture on the same channel to confirm that the observed counter behavior matches the lab traffic. No live radio run is part of this implementation.
