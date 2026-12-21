"""How cra-components.yaml entries combine with detected components."""

from pathlib import PurePosixPath

import pytest

from cra_kit.detect.merge import merge
from cra_kit.model import Component, IdentitySource, Origin, Usage


def detected(**kw):
    base = dict(
        name="CMSIS-Core",
        version="5.6",
        purl="pkg:generic/cmsis-core@5.6",
        path="Drivers/CMSIS",
        origin=Origin.COPIED_SOURCE,
        usage=Usage.DECLARED_UNVERIFIED,
        identity_source=IdentitySource.DERIVED,
    )
    base.update(kw)
    return Component(**base)


def declared(**kw):
    base = dict(
        name="CMSIS",
        path="Drivers/CMSIS",
        origin=Origin.CRA_COMPONENTS,
        usage=Usage.USER_DECLARED,
        identity_source=IdentitySource.NONE,
    )
    base.update(kw)
    return Component(**base)


def test_declared_entry_covering_the_path_replaces_the_detected_one():
    entry = declared(
        version="5.9.0",
        purl="pkg:github/a/b@5.9.0",
        identity_source=IdentitySource.CRA_COMPONENTS,
    )
    [c], _ = merge([detected()], [entry], None)
    assert (c.name, c.version, c.purl) == ("CMSIS", "5.9.0", "pkg:github/a/b@5.9.0")
    assert c.origin == Origin.CRA_COMPONENTS
    assert c.identity_source == IdentitySource.CRA_COMPONENTS
    assert c.usage == Usage.USER_DECLARED


def test_declared_other_version_without_identity_drops_the_derived_identity():
    """A PURL derived for 5.6 must not be shown next to a declared 5.9.0."""
    [c], _ = merge([detected()], [declared(version="5.9.0")], None)
    assert c.version == "5.9.0"
    assert c.purl is None
    assert c.identity_source == IdentitySource.NONE


def test_declared_without_version_keeps_detected_version_and_identity():
    [c], _ = merge([detected()], [declared()], None)
    assert (c.version, c.purl) == ("5.6", "pkg:generic/cmsis-core@5.6")
    assert c.identity_source == IdentitySource.DERIVED


def test_build_evidence_under_the_path_marks_built():
    built = [PurePosixPath("Drivers/CMSIS/Core/x.c")]
    [c], _ = merge([], [declared()], built)
    assert c.usage == Usage.BUILT


def test_unmatched_components_are_all_kept():
    other = detected(name="lwip", path="third_party/lwip")
    result, _ = merge([other], [declared()], None)
    assert sorted(c.name for c in result) == ["CMSIS", "lwip"]


@pytest.mark.parametrize("order", [1, -1])
def test_declarations_never_remove_each_other(order):
    """A nested path declared before or after its parent: both stay."""
    dsp = declared(name="CMSIS-DSP", path="Drivers/CMSIS/DSP")
    cmsis = declared(name="CMSIS", path="Drivers/CMSIS")
    result, _ = merge([detected()], [dsp, cmsis][::order], None)
    assert sorted(c.name for c in result) == ["CMSIS", "CMSIS-DSP"]
    assert next(c for c in result if c.name == "CMSIS").version == "5.6"


def test_entry_matching_several_detected_components_keeps_them_and_warns():
    a = detected(name="lib-a", path="vendor/a", purl=None)
    b = detected(name="lib-b", path="vendor/b", purl=None)
    entry = declared(name="vendor-sdk", path="vendor")
    result, warnings = merge([a, b], [entry], None)
    assert sorted(c.name for c in result) == ["lib-a", "lib-b", "vendor-sdk"]
    assert len(warnings) == 1 and "vendor-sdk" in warnings[0]
