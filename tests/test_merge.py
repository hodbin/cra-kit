"""How cra-components.yaml entries combine with detected components."""

from pathlib import PurePosixPath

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
    [c] = merge(
        [detected()],
        [
            declared(
                version="5.9.0",
                purl="pkg:github/a/b@5.9.0",
                identity_source=IdentitySource.CRA_COMPONENTS,
            )
        ],
        None,
    )
    assert (c.name, c.version, c.purl) == ("CMSIS", "5.9.0", "pkg:github/a/b@5.9.0")
    assert c.origin == Origin.CRA_COMPONENTS
    assert c.identity_source == IdentitySource.CRA_COMPONENTS
    assert c.usage == Usage.USER_DECLARED


def test_declared_other_version_without_identity_drops_the_derived_identity():
    """A PURL derived for 5.6 must not be shown next to a declared 5.9.0."""
    [c] = merge([detected()], [declared(version="5.9.0")], None)
    assert c.version == "5.9.0"
    assert c.purl is None
    assert c.identity_source == IdentitySource.NONE


def test_declared_without_version_keeps_detected_version_and_identity():
    [c] = merge([detected()], [declared()], None)
    assert (c.version, c.purl) == ("5.6", "pkg:generic/cmsis-core@5.6")
    assert c.identity_source == IdentitySource.DERIVED


def test_build_evidence_under_the_path_marks_built():
    built = [PurePosixPath("Drivers/CMSIS/Core/x.c")]
    [c] = merge([], [declared()], built)
    assert c.usage == Usage.BUILT


def test_unmatched_components_are_all_kept():
    other = detected(name="lwip", path="third_party/lwip")
    result = merge([other], [declared()], None)
    assert sorted(c.name for c in result) == ["CMSIS", "lwip"]
