/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/* Nordic nRF52840 USB Dongle (PCA10059 Open USB Bootloader, VID 0x1915 PID 0x521F):
 *   0x00000000 .. 0x00001000 : Nordic MBR (untouched)
 *   0x00001000 .. 0x000DB000 : Kestrel application flash (872 KiB)
 *   0x000DB000 .. 0x000E0000 : KENC v1 encrypted storage (5 x 4 KiB NVMC pages: 8 KiB A/B + 4 KiB DEK)
 *   0x000E0000 .. 0x00100000 : Nordic Open USB DFU Bootloader + MBR params (untouched)
 *   RAM 0x20000000..0x200000FF reserved for Nordic MBR IRQ forwarding vector!
 */
MEMORY
{
  FLASH : ORIGIN = 0x00001000, LENGTH = 0x000DA000
  RAM   : ORIGIN = 0x20000100, LENGTH = 0x0003FF00
}
