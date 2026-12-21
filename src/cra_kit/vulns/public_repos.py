"""Reviewed list of public upstream repositories whose name may be sent to OSV
when cra-kit derived the PURL itself (rule 3: only public upstream
identifiers leave the machine). These are the libraries cra-kit recognises
(identity/known.py, identity/cpe.py) and the Zephyr project's own
repositories. Entries are owner/repo, or owner/* for a whole organisation.
"""

from __future__ import annotations

PUBLIC_REPOS = frozenset(
    {
        "freertos/freertos-kernel",
        "lwip-tcpip/lwip",
        "arm-software/cmsis_5",
        "arm-software/cmsis_6",
        "stmicroelectronics/stm32f4xx-hal-driver",
        "davegamble/cjson",
        "mbed-tls/mbedtls",
        "mbed-tls/tf-psa-crypto",
        "zephyrproject-rtos/*",
    }
)


def is_known_public(owner: str, repo: str) -> bool:
    owner, repo = owner.lower(), repo.lower().removesuffix(".git")
    return f"{owner}/{repo}" in PUBLIC_REPOS or f"{owner}/*" in PUBLIC_REPOS
