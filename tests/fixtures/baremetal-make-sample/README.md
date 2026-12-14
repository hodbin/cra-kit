# baremetal-make-sample (M2)

Makefile-based bare-metal project. Nothing can be detected from build
metadata; `cra-components.yaml` is the only source of component identity.
`tinyprintf` deliberately has no version: the SBOM must show it as
"version unknown", not hide it.

Note: CMSIS Core's own header says 5.6 (`__CM_CMSIS_VERSION_*`) while the
pack release declared in `cra-components.yaml` is 5.9.0. CMSIS Core and the
CMSIS pack are versioned separately; the declared value wins and the header
value is not used.
