/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* LilyGO T-Echo / T-Echo Lite (nRF52840 + Adafruit nRF52 Bootloader S140 v6.1.1):
 *   0x00000000 .. 0x00026000 : MBR + S140 v6.1.1 SoftDevice (untouched)
 *   0x00026000 .. 0x000E8000 : Kestrel application flash (776 KiB)
 *   0x000E8000 .. 0x000ED000 : KENC v1 encrypted storage (5 x 4 KiB NVMC pages: 8 KiB Slot A + 8 KiB Slot B + 4 KiB DEK)
 *   0x000F4000 .. 0x00100000 : Adafruit UF2 / Serial DFU Bootloader (untouched)
 *   RAM 0x20000000..0x200000FF reserved for Nordic MBR IRQ forwarding vector!
 */
MEMORY
{
  FLASH : ORIGIN = 0x00026000, LENGTH = 0x000C2000
  RAM   : ORIGIN = 0x20000100, LENGTH = 0x0003FF00
}
