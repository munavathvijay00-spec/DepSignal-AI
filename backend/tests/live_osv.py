from backend.scanner.osv import scan
from backend.scanner.parser import requirements


def test_requests_cve_2018_18074_patch_boundary():
    affected, patched = scan(requirements("requests==2.19.0\nrequests==2.20.0"))
    for result in (affected, patched):
        assert result["status"] != "unknown" and "reason" not in result
    ids = {"GHSA-x84v-xcm2-53pg", "PYSEC-2018-28", "CVE-2018-18074"}
    matches = [a for a in affected["advisories"] if a["advisory_id"] in ids]
    assert matches and all(a["fixed_versions"] == ["2.20.0"] and a["references"] for a in matches)
    assert ids.isdisjoint(a["advisory_id"] for a in patched["advisories"])
