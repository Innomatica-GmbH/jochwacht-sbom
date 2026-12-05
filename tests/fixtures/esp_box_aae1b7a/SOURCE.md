Real files of espressif/esp-box aae1b7a (2026-06-01), Apache-2.0 (LICENSE):
components/bsp/idf_component.yml and
examples/esp_joystick/joystick_controller/main/idf_component.yml. #520:
the bsp names esp-box, esp-box-lite and esp-box-3 with require: "no"
(downloaded, not a requirement); all stood as required, and esp-box-3,
which the example names too, was lost as one with esp-box.
