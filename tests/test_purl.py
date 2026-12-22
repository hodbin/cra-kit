import pytest

from cra_kit.identity.purl import generic_purl, git_purl, is_valid_purl


@pytest.mark.parametrize(
    "url, rev, expected",
    [
        (
            "https://github.com/zephyrproject-rtos/zephyr",
            "v4.5.0",
            "pkg:github/zephyrproject-rtos/zephyr@v4.5.0",
        ),
        (
            "https://github.com/FreeRTOS/FreeRTOS-Kernel.git",
            "V11.1.0",
            "pkg:github/freertos/freertos-kernel@V11.1.0",
        ),
        ("https://gitlab.com/Group/Proj", "abc123", "pkg:gitlab/group/proj@abc123"),
        (
            "https://git.savannah.nongnu.org/git/lwip.git",
            "STABLE-2_2_0_RELEASE",
            "pkg:generic/lwip@STABLE-2_2_0_RELEASE"
            "?vcs_url=git+https://git.savannah.nongnu.org/git/lwip.git@STABLE-2_2_0_RELEASE",
        ),
    ],
)
def test_git_purl(url, rev, expected):
    assert git_purl(url, rev) == expected
    assert is_valid_purl(expected)


def test_git_purl_needs_url_and_revision():
    assert git_purl("", "v1") is None
    assert git_purl("https://github.com/a/b", "") is None


def test_generic_purl():
    assert generic_purl("lwip", "2.2.0") == "pkg:generic/lwip@2.2.0"


@pytest.mark.parametrize("value", ["lwip", "pkg:", "pkg:generic", "pkg:generic/a b@1", "cpe:2.3:a"])
def test_invalid_purls(value):
    assert not is_valid_purl(value)


@pytest.mark.parametrize(
    "url",
    [
        "git@github.com:FreeRTOS/FreeRTOS-Kernel.git",
        "ssh://git@github.com/FreeRTOS/FreeRTOS-Kernel.git",
        "git://github.com/FreeRTOS/FreeRTOS-Kernel",
    ],
)
def test_git_purl_understands_ssh_and_git_urls(url):
    assert git_purl(url, "V11.1.0") == "pkg:github/freertos/freertos-kernel@V11.1.0"


def test_generic_git_purl_never_carries_credentials():
    purl = git_purl("https://user:secret@git.example.com/team/lib.git", "v1")
    assert "secret" not in purl and "user" not in purl
