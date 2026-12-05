A west workspace as `west init -l example-application` and `west update`
lay it out, with the real manifests (Apache-2.0, LICENSE in each folder):
- example-application/west.yml: zephyrproject-rtos/example-application 38a6d9b
  (2026-08-10); imports zephyr (revision main) with name-allowlist cmsis_6,
  hal_nordic, hal_stm32 (west.yml:13-23).
- zephyr/west.yml: zephyrproject-rtos/zephyr main at 51a759b (2026-12-05),
  where `west update` checks main out that day. cmsis_6 1c1840a (line 132),
  hal_nordic ab12c8b (206), hal_stm32 ba344b9 (262).
- .west/config: the file west writes for that layout (written here, not copied).
#472 (coordination 05.12.2026).
