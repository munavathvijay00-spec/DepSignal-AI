import pytest
from backend.scanner.parser import requirements
from backend.scanner.osv import scan


def test_pin():
    rows = requirements("# note\nFoo_Bar[x] == v01.2RC01 \\\n --hash=sha256:abc # comment\nfoo.bar==1.2rc1")
    calls = []
    results = list(scan(rows, lambda body: calls.append(body) or {}))
    assert calls == [dict(package=dict(ecosystem="PyPI", name="foo-bar"), version="1.2rc1")]
    assert [r["status"] for r in results] == ["no known match"] * 2


@pytest.mark.parametrize("line", ["a>=1,<2", "a", "a==1.*", "-r other", "a===xyz",
                                  "a @ https://example.org/a", "a==1; python_version<'3.9'", "a==1\\"])
def test_unknown(line):
    result, = scan(requirements(line), lambda _: pytest.fail())
    assert result["status"] == "unknown" and result["installed_version"] is None


@pytest.mark.parametrize("response", [None, {"error": "failure"}, {"vulns": None}, {"vulns": [{}]}])
def test_bad_response(response):
    result, = scan(requirements("a==1"), lambda _: response)
    assert result["status"] == "unknown"


def test_timeout():
    def timeout(_):
        raise TimeoutError
    result, = scan(requirements("a==1"), timeout)
    assert result["status"] == "unknown"


def test_pages():
    # Synthetic OSV response for isolated parser tests.
    def entry(name, fix):
        return dict(package=dict(name=name, ecosystem="PyPI"),
                    ranges=[dict(type="ECOSYSTEM", events=[dict(introduced="0"), dict(fixed=fix)])])
    item = dict(id="TEST", affected=[entry("A", "2"), entry("b", "3")],
                references=[dict(url="https://example.org")], database_specific=dict(severity="HIGH"))
    def fetch(body):
        if "page_token" not in body:
            return dict(next_page_token="next", vulns=[dict(item, withdrawn="2020-01-01", id="OLD")])
        assert body["page_token"] == "next"
        return dict(vulns=[item, item])
    result, = scan(requirements("a==1"), fetch)
    assert result["status"] == "affected"
    assert result["advisories"] == [dict(advisory_id="TEST", fixed_versions=["2"],
                                           severity="HIGH", references=["https://example.org"])]


@pytest.mark.parametrize("version", [2, 3])
def test_lock(version):
    import json
    from backend.scanner.parser import npm_lock
    packages = {"": {}, "node_modules/a/node_modules/@org/b": {"version": "1.0.0-beta.2"},
                "node_modules/b": {"version": "^1"}, "node_modules/local": {"link": True}}
    calls = []
    rows = npm_lock(json.dumps(dict(lockfileVersion=version, packages=packages)))
    results = list(scan(rows, lambda body: calls.append(body) or {}))
    assert calls == [dict(package=dict(ecosystem="npm", name="@org/b"), version="1.0.0-beta.2")]
    assert [r["status"] for r in results] == ["no known match", "unknown", "unknown"]


@pytest.mark.parametrize("ecosystem", ["PyPI", "npm"])
@pytest.mark.parametrize("version, expected", [
    ("1.0.0", ["1.2.0"]), ("1.2.0", []), ("1.9.0", []),
    ("2.0.0", ["2.10.0"]), ("2.9.0", ["2.10.0"]), ("2.10.0", []),
    ("3.0.0", []), ("4.0.0", []),
])
def test_fix_boundaries(ecosystem, version, expected):
    from backend.scanner.osv import advisory
    package = dict(name="demo", ecosystem=ecosystem)
    events = [{"introduced": "1.0.0"}, {"fixed": "1.2.0"},
              {"introduced": "2.0.0"}, {"fixed": "2.10.0"},
              {"introduced": "3.0.0"}, {"last_affected": "3.1.0"},
              {"introduced": "4.0.0"}]
    interval = dict(type="SEMVER" if ecosystem == "npm" else "ECOSYSTEM", events=events)
    record = dict(id="TEST", affected=[dict(package=package, ranges=[interval])])
    assert advisory(record, package, version)["fixed_versions"] == expected
