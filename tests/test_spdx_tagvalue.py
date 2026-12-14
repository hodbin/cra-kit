from cra_kit.detect.spdx_tagvalue import read

DOC = """SPDXVersion: SPDX-2.3
SPDXID: SPDXRef-DOCUMENT
Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-a

##### Package: a
PackageName: a
SPDXID: SPDXRef-a
PackageVersion: 1.0
PackageSupplier: Organization: X
PackageDownloadLocation: NOASSERTION
ExternalRef: PACKAGE-MANAGER purl pkg:generic/a@1.0
ExternalRef: PACKAGE-MANAGER purl pkg:generic/a-second@1.0
PackageComment: <text>first line
PackageName: not-a-package
</text>

FileName: ./x.c
SPDXID: SPDXRef-File-x

##### Package: b
PackageName: b
SPDXID: SPDXRef-b
FilesAnalyzed: false
"""


def test_reads_packages_files_and_implicit_containment(tmp_path):
    path = tmp_path / "doc.spdx"
    path.write_text(DOC)
    doc = read(path)
    assert set(doc.packages) == {"SPDXRef-a", "SPDXRef-b"}
    a = doc.packages["SPDXRef-a"]
    assert (a.version, a.supplier, a.download_location) == ("1.0", "Organization: X", None)
    assert a.purl == "pkg:generic/a@1.0"  # first one wins
    assert doc.contained_files("SPDXRef-a") == ["./x.c"]
    assert doc.contained_files("SPDXRef-b") == []


def test_rejects_non_spdx2_documents(tmp_path):
    import pytest

    from cra_kit.detect.spdx_tagvalue import TagValueError

    path = tmp_path / "doc.spdx"
    path.write_text("SPDXVersion: SPDX-3.1\n")
    with pytest.raises(TagValueError, match="spdx-version 2.3"):
        read(path)
