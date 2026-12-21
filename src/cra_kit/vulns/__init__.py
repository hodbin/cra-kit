"""`cra-kit vulns`: known vulnerabilities for the components of an SBOM.

Sources, in the order the evidence showed works for embedded C:
NVD by CPE (with a dictionary check first), OSV by git repository + tag, and
EUVD for enrichment only (EUVD id, KEV listing). A result of zero records is
never reported as "no vulnerabilities"; see model.ComponentStatus.
"""
