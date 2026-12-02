# Bare-Metal Bring-Up Guide (DTCM / OCRAM)

[← Back to README](../README.md)

This document summarizes the hardware-verified bring-up sequence for running custom bare-metal ARM Cortex-M7 firmware on a stock Google Stadia Controller (`MIMXRT1061`, PVT) without modifying fuses or NOR flash.

---

## 1. Execution Path (`ROMC` Session Mode)

1. Put the controller in NXP BootROM SDP mode (`1fc9:0135`): hold **`Options (...)`** while plugging in USB-C, then hold **`Options + Assistant + Y + A`** for a few seconds.
2. Run the one-command loader [`tools/boot_dtcm.py`](../tools/boot_dtcm.py) (requires `hidapi`):
   ```bash
   python3 tools/boot_dtcm.py --bin firmware/stadia-ram-hello/build/stadia_hello.bin --console
   ```
   It queries `SDP ERROR_STATUS`, invokes [`tchebb/nxp-sdp-overrun`](https://github.com/tchebb/nxp-sdp-overrun) automatically if HAB is Closed (`0x12343412`), verifies HAB Open (`0x56787856`), uploads the unsigned IVT image (`csf = 0`) via `SDP WRITE_FILE (0x0404)` to `0x20000000`, jumps via `SDP JUMP_ADDRESS (0x0b0b)` to `0x20000400`, and optionally attaches to the live USB CDC-ACM console.
3. Note: `SDP READ_REGISTER` remains masked in `ROMC` session mode (`0x89232389` / `4323ccdc7eba4de9`); for NOR preservation dumps or `OCOTP` reads, load a standard `MIMXRT1062` `ivt_flashloader.bin` (`15a2:0073`, `blhost`).

---

## 2. Live Debug Console (USB CDC-ACM on `USB1`)

- **Critical i.MX RT1060 DMA constraint:** `USB1` (`0x402E0000`) DMA **cannot access DTCM (`0x20000000`)**. Place `dQH`, `dTD`, and endpoint TX/RX buffers in **OCRAM (`0x20200000`)**.
- Use a **non-blocking TX ring buffer** drained from the main USB poll loop (with ZLP handling on exact 64-byte chunks) so an idle host port (`DTR=1` without a reader) cannot stall the main loop or overflow `LPUART3` RX during Bluetooth traffic.

---

## 3. Inputs, LEDs & I2C Peripherals

- **Ring LED (`TI LP5562` @ `LPI2C2` `0x30`, `GPIO_B0_04/05` `ALT2`):**
  - `0x0E` (`W_PWM`) = White, `0x03` (`G_PWM`) = Orange/Amber, `0x04` (`R_PWM`) = Red, `0x02` (`B_PWM`) = unwired.
- **17 Digital Buttons:** Active-low with pull-ups on `GPIO1..4` (see full table in [docs/hardware-pinout.md](hardware-pinout.md)).
- **Analog Thumbsticks (`ADC1` `0x400C4000`, `GPIO_AD_B1_04..07` `ALT5`, `pad=0`):**
  - `RX` = `ADC1_IN9`, `RY` = `ADC1_IN10`, `LX` = `ADC1_IN11`, `LY` = `ADC1_IN12` (idle `~2000–2150`).
- **Hall-Effect Triggers (`L2`/`R2`, `ADC1_IN13` / `ADC1_IN8`):**
  - **Power enable:** drive **`GPIO2_10` (`GPIO_B0_10`, `0x401F8164 = ALT5`) LOW (`DR = 0`, `GDIR = 1`)**. If left high-Z or driven HIGH, both channels float around `~330` and discharge under sampling.
  - Measured 12-bit ranges with `GPIO2_10 = 0`:
    - `R2` (`ADC1_IN8`, `GPIO_AD_B1_03`): idle `~1747`, full press `~616`.
    - `L2` (`ADC1_IN13`, `GPIO_AD_B1_08`): idle `~1734`, full press `~578`.
- **`LPI2C1` (`0x403F0000`, `GPIO_AD_B1_00/01` `ALT3`, `MCFGR1 = 1` `/2` prescaler — all 4 chips verified):**
  - `0x1A` (`WM8904` codec), `0x3B` (`TS3A227E` 3.5 mm jack switch), `0x55` (`BQ2742X` fuel gauge — pulse `GPIO2_28` `HIGH→LOW→HIGH→Hi-Z` at boot to exit shutdown, then read SOC @ `0x1C` & mV @ `0x04` to populate Switch Pro HID battery byte `pkt[3]`), `0x6B` (`BQ25601` charger — charging/VBUS bits in `REG08`).
- **Haptics / Rumble (`FlexPWM4` SM2/SM3 Ch A + `XBARA1`):**
  - Enable `XBARA1` (`CCM_CCGR2` bits `23:22`) and route `LOGIC_HIGH (0x01)` to `FLEXPWM4_FAULT0..3` (`0x13F`, `0x140`, `0x125`, `0x126`), plus clear `SM[2..3].DISMAP0 (+0x2C) = 0` (**never** write `DISMAP1 +0x2E`, reserved on `MIMXRT1061` → BusFault).
  - Configure `SM2` (`GPIO_B1_14` `ALT1`, `GPIO2_16` active-LOW EN) and `SM3` (`GPIO_B1_15` `ALT1`, `GPIO2_17` active-LOW EN) matching stock `PWM_Init` + `PWM_SetupPwm`: `CTRL2 = INDEP | FORCE`, `CTRL = FULL | PRSC(/64) | LDMOD`, `VAL1 = 69` (~30 kHz @ 132 MHz IPG / 64), `LDOK` before `RUN` (no `CLDOK`). Decode Switch HD rumble (`A2 10` / `A2 01`, gated by `subcmd 0x48`) with a ~1.5 s safety watchdog.
- **On-controller shortcuts (`stadia-ram-hello` — `Stadia` alone remains Switch `Home` / Quick Menu):**
  - Hold **`Assistant`** (~1 s): flashes orange/green, disconnects active peer, evicts its RAM `Link Key`, and re-enters discoverable scan.
  - Hold **`Stadia + Assistant`** (~1.5 s): flashes orange and enters **Zero-Fuse Low-Power `STOP` Suspend** (LED off; DTCM firmware and `g_link_keys[4]` retained!). Press **`Stadia`** once to wake. Also triggers automatically on battery-only idle (~3 min disconnected / ~10 min connected).
  - Hold **`Stadia + Assistant + Capture`** (~2.5 s): flashes red and executes stock `PMIC_KILL` (`GPIO4_03 = 0`, then `GPIO4_02 = 1`) for clean 0 V hardware power-off.

---

## 4. Zero-Fuse Low-Power Suspend (`STOP` Mode with DTCM Retention)

To avoid burning `FIELD_RETURN` or touching NOR flash while still keeping the DTCM firmware and cached Bluetooth `Link Keys` alive between sessions, `stadia-ram-hello` implements hardware `STOP` suspend (`stadia_enter_sleep()`, verified in [evidence/cdc_suspend_power.log](../evidence/cdc_suspend_power.log)):

1. **Board-level peripheral shutdown:** Disconnects active BT ACL (`HCI_Disconnect 0x0406`), drives `BT_REG_ON` (`GPIO3_20`) = `0`, disables `LPUART3` and puts `GPIO_EMC_13..16` into Hi-Z input (eliminating UART back-power leakage into `BCM43458F`), disables Hall triggers (`GPIO2_10 = 1`), puts `LP5562` into shutdown (`REG 0x00 = 0x00`), stops `FlexPWM4` & `ADC1`, suspends `USB1` (`USBPHY_PWD = 0xFFFFFFFF`, `USBPHY_CTRL_SET = CLKGATE`), and gates `CCM_CCGR0..6 &= 0x55555555`.
2. **SoC low-power state (`PGC_CPU_CTRL = 0`, `PGC_MEGA_CTRL = 0`):** Switches core to 24 MHz `osc_clk`, powers down all PLLs & PFDs (`PLL_ARM`, `PLL_SYS`, `PLL_USB1/2`, `PLL_AUDIO/VIDEO/ENET`, `PFD_480/528`), enables Weak `2P5`/`1P1` LDOs + `PMU_MISC0` `STOP_MODE_CONFIG` (`0x7000`) + `FET_ODRIVE`, sets `SCB_SCR = SLEEPDEEP` and `CCM_CLPCR = 0x08280022` (`LPM=2`, `VSTBY=0`, `SBYOS=0`, bracketed by NXP errata `ERR007265` on `GPC_IMR2` bit 9), and executes `WFI` with `PRIMASK = 1`.
   - **Important silicon findings:** Keep `PGC_CPU_CTRL = 0` (setting it to `1` powers down Cortex-M7 and triggers BootROM NOR reset on wake). Do **not** switch `DCDC_REG0` to DCM without stock `DCDC_Init` or assert `VSTBY`/`RBC_EN` (causes rail brownout on PVT hardware). On wake, clear `USBPHY_CTRL` `SFTRST` and `CLKGATE` in **two separate writes** (`IMXRT1060RM §41.5.4`) and re-init `USB1` **after** `bt_boot_and_advertise()` so EP0 responds immediately to macOS enumeration.
3. **Wakeup, active auto-reconnect & measured battery life:** Armed on **`Stadia` (`GPIO2_11`)** asynchronous Low-Level (`ICR1 = 0b00`) via **IRQ 82** (`GPIO2_Combined_0_15_IRQn`, `GPC_IMR3 = ~(1<<18)`, `NVIC_ISER2 = 1<<18`). Immediately after `WFI` (before booting BT/LED/Hall/USB), the firmware samples `BQ2742X` `AverageCurrent (0x10)`. Once `BCM43458F` finishes booting, if a paired host `Link Key` is cached (`g_last_peer_valid`), the controller **actively pages the last paired host** (`HCI_Create_Connection 0x0405` with `allow_role_switch = 1` → `0x0411` auth → `0x0413` encrypt → outgoing L2CAP `0x0011` HID Control & `0x0013` HID Interrupt, fast white LED blink), falling back cleanly to open scan on page timeout (`0x04`):
   - **Pure battery standby (unplugged, `mode 2` and `mode 4`):** **`-15 mA`** measured (`~129 hours / ~5.4 days` on the 1,937 mAh battery), with **`KEYS=1` preserved** across unplugged sleep & wake.
   - **Active wake auto-reconnect (verified live):** Pressing `Stadia` wakes from `STOP` and reconnects straight to `BT=1/0/1` (ACL + HID Interrupt ready, zero SDP needed, zero clicks on host).
   - **Sleeping while plugged into USB-C:** Net battery charging increases from **`+419–431 mA`** (active) to **`+514–525 mA`** (asleep, `~83–106 mA` board load removed) while preserving DTCM indefinitely.

---

## 5. Classic Bluetooth HID (`BCM43458F` on `LPUART3`)

1. **Power-on CTS strap:** Mux `GPIO_EMC_15` (`0x401F8050`) to `ALT5` (`GPIO4_15`) and hold **LOW** while pulsing `BT_REG_ON` (`GPIO3_20`, `GPIO_EMC_34`) low→high (~50 ms each), then switch `GPIO_EMC_15` back to `ALT2` (`LPUART3_CTS_B`).
2. **`LPUART3` (`0x4018C000`, `115200` baud):** Enable `RXRTSE` (`MODIR` bit 3) and TX/RX FIFOs (`FIFO` `+0x28`).
3. **Patchram upload:** Send `HCI_Reset (0x0C03)`, `Download_Minidriver (0xFC2E)`, then the 228 `.hcd` packets extracted from `slot_a_bruce.bin` (`0x6012f5d0..0x6013c69a`, `53,450 B`).
4. **SDP pagination (critical for macOS):** macOS sends `SDP_ServiceAttributeRequest` with `MaxAttributeByteCount = 0x0100` (256 B). HID records exceeding 256 B **must** be paginated using a 2-byte `ContinuationState`, otherwise macOS silently drops L2CAP SDP and disconnects ACL 15 s later (`0x13`).
5. **Switch Pro Controller (`057E:2009`) SPI calibration & stick parameters (critical for macOS `GCController` & Switch 2):**
   - Factory stick calibration (`0x603D..0x604E`): pack both X and Y ranges as `0x540` (`1344`, `{ 0x40, 0x05, 0x54 }`) around `0x800` center (`{ 0x00, 0x08, 0x80 }`) so Stadia sticks reach full `±1.00`.
   - Factory stick parameters (`0x6086..0x6097` Left, `0x6098..0x60A9` Right): do **not** return `0xFF × 18` — bytes `3..5` encode the deadzone (`0xFFF = 4095`), which causes hosts to clamp all 4 stick axes to `0.00`. Return the standard Pro Controller parameter block (`deadzone = 0x0AE = 174`), and handle combined/overlapping SPI reads byte-by-byte (Switch 2 reads `0x6080` len `0x18` spanning `0x6080..0x6097`, and `0x603D` len `0x19` spanning `0x603D..0x6055`).
6. **Nintendo Switch 2 pairing requirements (critical — skipping these causes instant `0x13` disconnect right after L2CAP open):**
   - Reply **`Auth_Requirements = 0x04` (General Bonding)** in `HCI_IO_Capability_Request_Reply` (not `0x02` Dedicated Bonding).
   - Enable Role Switch + Sniff Mode via `HCI_Write_Default_Link_Policy_Settings (0x080F)` = `0x0005` (Switch 2 immediately enters Sniff Mode `HCI EVT 0x14` after L2CAP `0x0011`/`0x0013` open).
   - Echo the incoming MTU option (`01 02 A0 02`) in `L2CAP_Configuration_Response (0x05)`.
   - Keep `0x3F` mode event-driven (no unsolicited `0x3F` flood right after `0x0013` opens); pressing `L + R` triggers Switch 2's full Pro Controller init sequence (`0x02`, `0x08`, `0x10`, `0x03 0x30`, `0x40`, `0x30`, `0x48`).
7. **RAM `Link Key` cache (same-session instant reconnect):**
   - Cache up to 4 `(bd_addr, link_key)` entries from `HCI_Link_Key_Notification (0x18)` (redacted in CDC logs), reply to `HCI_Link_Key_Request (0x17)` with `0x040B` (`Link_Key_Request_Reply`) for instant encrypted reconnect without re-pairing, and auto-evict on `HCI_Authentication_Complete (0x06)` failure.
8. **Verified end-to-end on macOS & Nintendo Switch 2:**
   - **macOS (`GameController.framework` & HID):** enumerates natively as `Switch Pro Controller` (`extendedGamepad = true`); all buttons (`A/B/X/Y`, `L1/R1`, `L2/ZL` & `R2/ZR` with zero-chatter hysteresis, `L3/R3`, `Plus/Minus`, 4-way `D-Pad`), all 4 analog axes (`[-1.00..+1.00]`), real battery + charging nibble (`0x90`), Bluetooth HD rumble (`A2 10` Left & Right motors), RAM `Link Key` fast reconnect, `Assistant` re-pair, `Stadia + Assistant` low-power `STOP` suspend (`-15 mA` with `KEYS=1` retained), and `Stadia + Assistant + Capture` `PMIC_KILL` power-off verified live.
   - **Nintendo Switch 2:** pairs via *Controllers → Change Grip/Order* (`L + R`), completes full Pro Controller init, and all buttons, triggers (`L2`/`R2`), and sticks work live.
