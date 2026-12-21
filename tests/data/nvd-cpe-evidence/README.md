# NVD CPE dictionary evidence for identity/cpe.py

Retrieved 2026-12-21 from the NVD CPE API 2.0
(`https://services.nvd.nist.gov/rest/json/cpes/2.0`).

- `kw-*.summary.json`: `keywordSearch=<name>`, reduced to counts per
  part:vendor:product. Used only to find the vendor/product names; cra-kit
  never sends keyword searches.
- `<name>-<version>.json`: full responses to `cpeMatchString=cpe:2.3:<part>:<vendor>:<product>:<version>`.

Findings:
- FreeRTOS kernel: `o:amazon:freertos`; versions without the leading "V"
  (`11.1.0` exists, `v11.1.0` does not).
- lwIP: `a:lwip_project:lwip`; 2.2.0 is not in the dictionary (yet), so
  `cra-kit vulns` reports it as "CPE not in dictionary".
- cJSON: `a:davegamble:cjson`.
- CMSIS: only `o:arm:cmsis-rtos`, which is not CMSIS-Core; STM32: only
  products other than the HAL drivers. Neither is in the table.

This product uses the NVD API but is not endorsed or certified by the NVD.
