# `stadia-ram-hello` — Bare-Metal DTCM Firmware (Switch Pro Controller over Classic BT HID)

Minimal freestanding Cortex-M7 firmware for the Google Stadia Controller (`MIMXRT1061` + `BCM43458F`) loaded temporarily into DTCM (`0x20000000`, entry `0x20000400`) via `tchebb/nxp-sdp-overrun` (`ROMC` session mode, no fuse/flash writes).

## Features
- **Classic Bluetooth HID (`057E:2009` Nintendo Switch Pro Controller):** `BCM43458F` CTS strap + `.hcd` `patchram`, paginated SDP (`MaxAttributeByteCount` + 2-byte `ContinuationState`), SSP + encryption, RAM `Link Key` cache (4 slots, same-session instant reconnect), L2CAP HID Control/Interrupt (`PSM 0x0011`/`0x0013`), SPI stick calibration (`0x603D`) and deadzone parameters (`0x6086`/`0x6098`), HCI ACL reassembly (`PB = 01b`).
- **Full Inputs:** 17 digital buttons, `LX/LY` & `RX/RY` analog sticks (`ADC1_IN9..12`), and `L2`/`R2` Hall-effect triggers (`ADC1_IN13`/`IN8`, enabled via active-LOW `GPIO2_10 = 0` with hysteresis).
- **Hardware Haptics (`FlexPWM4` + `XBARA1`):** Decodes Switch HD rumble (`A2 10` / `A2 01`, `subcmd 0x48`) and drives both ERM motors at ~30 kHz (`PWM4` SM2/SM3 Ch A on `GPIO_B1_14`/`15` + active-LOW enables `GPIO2_16`/`17`) with a ~1.5 s safety watchdog.
- **Real Battery, Zero-Fuse Suspend & Power Shortcuts:** Wakes `BQ2742X` (`0x55`) via `GPIO2_28` and polls `BQ2742X` (`SOC`, `mV`, signed `AverageCurrent` `mA`) + `BQ25601` (`0x6B`) for real Switch Pro HID battery/charging reporting (`pkt[3]`).
  - **`Assistant` (~1 s):** Disconnect & evict peer `Link Key` for re-pairing.
  - **`Stadia + Assistant` (~1.5 s)** (or battery-only auto-suspend after ~3 min disconnected / ~10 min connected idle): Enters low-power `STOP` suspend (`mode 4`: all peripherals + all PLLs/PFDs off, Weak `2P5`/`1P1` LDOs, `PGC_CPU_CTRL = 0` so 100 % of DTCM firmware and `g_link_keys[4]` survive!). Measured **`-15 mA`** on battery (`~5.4 days` on 1,937 mAh); press **`Stadia`** once (`GPIO2_11` → IRQ 82) to wake and **auto-reconnect directly** to the last paired host (`HCI_Create_Connection` + auth/encrypt + L2CAP `0x0011`/`0x0013`, falling back to discoverable scan if the host is offline).
  - **`Stadia + Assistant + Capture` (~2.5 s):** Clean `PMIC_KILL` hardware power-off (`GPIO4_03 = 0`, `GPIO4_02 = 1`, 0 V).
  - *(`Stadia` alone remains Nintendo Switch `Home` / Quick Menu.)*
- **USB CDC-ACM Live Console:** Non-blocking TX ring buffer + RX diagnostic commands (`b` battery + `LAST SLEEP`, `d` power/PLL/DCDC regs, `i` 5/5 I2C scan, `p` PWM4 regs, `m <L> <R>` manual rumble, `z <1..4>` / `Z <1..4>` sleep modes) on `USB1` (`0x402E0000`) using OCRAM (`0x20200000`) for DMA descriptors/buffers.

## Build & Boot

1. Extract the Broadcom `.hcd` patchram header from your own local `slot_a_bruce.bin` dump (not redistributed in this repo):
   ```bash
   python3 ../../tools/extract_hcd.py /path/to/slot_a_bruce.bin -o bcm43458f_hcd.h
   ```
2. Compile with `arm-none-eabi-gcc`:
   ```bash
   make clean all
   ```
3. Enter NXP BootROM SDP mode (`1fc9:0135`): hold **`Options (...)`** while plugging in USB-C, then hold **`Options + Assistant + Y + A`** for a few seconds, and boot in one command:
   ```bash
   python3 ../../tools/boot_dtcm.py --bin build/stadia_hello.bin --console
   ```
   See [docs/bare-metal-bringup.md](../../docs/bare-metal-bringup.md) for details.
