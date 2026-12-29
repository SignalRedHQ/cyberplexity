import unittest
import triage_findings as T


class TriageTests(unittest.TestCase):
    def test_describe_pulls_evidence(self):
        finding = {"ids": ["X1"], "title": "Thing", "severity": "high"}
        rec = {"attacker": "remote user", "impact": "reads other data",
               "preconditions": "http enabled", "violating_condition": "no check"}
        d = T._describe(finding, rec)
        self.assertEqual(d["id"], "X1")
        self.assertEqual(d["attacker"], "remote user")
        self.assertEqual(d["condition"], "no check")

    def test_fallback_keeps_self_severity_when_model_fails(self):
        # stub Agent to raise, so triage must fall back to each finding's own severity
        import deep_audit
        orig = deep_audit.Agent

        class Boom:
            def __init__(self, *a, **k):
                raise RuntimeError("no network")
        deep_audit.Agent = Boom
        try:
            findings = [{"ids": ["A"], "title": "a", "severity": "medium"},
                        {"ids": ["B"], "title": "b", "severity": "low"}]
            out = T.triage(findings, {}, "m", "k")
        finally:
            deep_audit.Agent = orig
        self.assertEqual([f["triage_severity"] for f in out], ["medium", "low"])

    def test_model_verdicts_override_self(self):
        import deep_audit
        orig = deep_audit.Agent

        class Stub:
            def __init__(self, *a, **k):
                pass
            def run(self, prompt, schema, stage, **k):
                return {"verdicts": [{"id": "A", "severity": "low", "reason": "r"},
                                     {"id": "B", "severity": "high", "reason": "r"}]}
        deep_audit.Agent = Stub
        try:
            findings = [{"ids": ["A"], "title": "a", "severity": "high"},
                        {"ids": ["B"], "title": "b", "severity": "low"}]
            out = T.triage(findings, {}, "m", "k")
        finally:
            deep_audit.Agent = orig
        self.assertEqual([f["triage_severity"] for f in out], ["low", "high"])


if __name__ == "__main__":
    unittest.main()
