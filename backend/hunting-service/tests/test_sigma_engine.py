"""SigmaEngine conversion tests — the Splunk/ES/KQL/SQL backends must all
emit detection terms for both Sigma mapping selections and list selections."""

from app.services.sigma_engine import SigmaEngine

MAPPING_RULE = """title: Live Spine Error Burst
logsource:
  product: custom
detection:
  selection:
    Category: network
    Level: ERROR
  condition: selection
"""

LIST_RULE = """title: Suspicious PowerShell CommandLine
logsource:
  product: windows
detection:
  selection:
    - CommandLine|contains: powershell -enc
    - Image: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe
  condition: selection
"""


def test_splunk_mapping_selection():
    spl = SigmaEngine.convert(MAPPING_RULE, "splunk")
    assert spl == 'Category="network" Level="ERROR"'


def test_splunk_list_selection():
    spl = SigmaEngine.convert(LIST_RULE, "splunk")
    assert 'CommandLine|contains="powershell -enc"' in spl
    assert 'Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"' in spl


def test_es_mapping_selection():
    es = SigmaEngine.convert(MAPPING_RULE, "elasticsearch")
    assert '"match": {"Category": "network"}' in es
    assert '"match": {"Level": "ERROR"}' in es


def test_kql_mapping_selection():
    kql = SigmaEngine.convert(MAPPING_RULE, "kql")
    assert kql == ' | where Category == "network" and Level == "ERROR"'


def test_sql_mapping_selection():
    sql = SigmaEngine.convert(MAPPING_RULE, "sql")
    assert sql == "SELECT * FROM events WHERE Category = 'network' AND Level = 'ERROR'"


def test_condition_excluded():
    for backend in ("splunk", "elasticsearch", "kql", "sql"):
        out = SigmaEngine.convert(MAPPING_RULE, backend)
        assert "condition" not in out


def test_empty_detection_returns_empty():
    assert SigmaEngine.convert("no detection section", "splunk") == ""


def test_unknown_backend_returns_rule():
    assert SigmaEngine.convert(MAPPING_RULE, "graylog") == MAPPING_RULE
