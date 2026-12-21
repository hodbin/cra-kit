from cra_kit.identity.cpe import apply_cpe_table, table_cpe
from cra_kit.model import Component, IdentitySource, Origin, Usage


def comp(name, version, **kw):
    return Component(
        name=name,
        version=version,
        origin=Origin.COPIED_SOURCE,
        usage=Usage.BUILT,
        identity_source=kw.pop("identity_source", IdentitySource.NONE),
        **kw,
    )


def test_freertos_version_drops_the_v():
    assert table_cpe(comp("FreeRTOS-Kernel", "V11.1.0")) == (
        "cpe:2.3:o:amazon:freertos:11.1.0:*:*:*:*:*:*:*"
    )


def test_no_cpe_for_commit_ids_unknown_versions_or_unlisted_libraries():
    assert table_cpe(comp("lwip", "e9a8638fc228e43a3156ed3ac602229af3e3c1d5")) is None
    assert table_cpe(comp("lwip", None)) is None
    assert table_cpe(comp("CMSIS-Core", "5.6")) is None


def test_existing_cpe_is_kept_and_identity_source_updated_only_when_none():
    explicit = comp("lwip", "2.2.0", cpe="cpe:2.3:a:x:y:1:*:*:*:*:*:*:*")
    declared = comp("cJSON", "1.7.18", identity_source=IdentitySource.CRA_COMPONENTS)
    bare = comp("lwip", "2.1.3")
    apply_cpe_table([explicit, declared, bare])
    assert explicit.cpe == "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*"
    assert declared.identity_source == IdentitySource.CRA_COMPONENTS
    assert declared.cpe == "cpe:2.3:a:davegamble:cjson:1.7.18:*:*:*:*:*:*:*"
    assert bare.identity_source == IdentitySource.DERIVED
