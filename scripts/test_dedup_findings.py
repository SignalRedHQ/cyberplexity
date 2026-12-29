import unittest
import dedup_findings as D


class DedupTests(unittest.TestCase):
    def _c(self, cid, sev, title, refs, dup=None):
        c = {"id": cid, "severity": sev, "title": title,
             "references": [{"path": p, "line": n} for p, n in refs]}
        if dup:
            c["duplicate_of"] = dup
        return c

    def test_shared_location_and_topic_merge(self):
        # realistic near-duplicate phrasings of one issue (as the audit actually emits them):
        # same source location, heavy topical overlap
        sup = [self._c("s1", "medium", "Process-wide Vault lets one request recover another request's anonymized PII", [("vault.py", 31)])]
        unr = [self._c("u1", "high", "Process-wide Vault lets another request recover anonymized PII via Deanonymize", [("vault.py", 33)]),
               self._c("u2", "low", "Process-wide Vault shares anonymized PII mappings so one request recovers another's values", [("vault.py", 30)])]
        findings, tally = D.dedup_candidates(sup, unr)
        self.assertEqual(len(findings), 1)             # all three are one issue
        self.assertEqual(findings[0]["severity"], "high")  # highest severity kept
        self.assertTrue(findings[0]["any_supported"])      # a supported member present
        self.assertEqual(findings[0]["merged"], 3)
        self.assertEqual(tally["high"], 1)

    def test_distinct_issues_stay_separate(self):
        sup = [self._c("s1", "high", "SQL injection via unescaped statistics value", [("bind.py", 651)])]
        unr = [self._c("u1", "low", "Log injection via newline in query text", [("driver.py", 480)])]
        findings, _ = D.dedup_candidates(sup, unr)
        self.assertEqual(len(findings), 2)

    def test_duplicate_of_link_merges_without_shared_refs(self):
        sup = [self._c("s1", "medium", "Totally different wording here alpha", [("a.py", 10)])]
        unr = [self._c("u1", "high", "Nothing in common lexically beta gamma", [("z.py", 999)], dup="s1")]
        findings, _ = D.dedup_candidates(sup, unr)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")

    def test_near_identical_titles_merge_without_shared_location(self):
        a = [self._c("s1", "medium", "URLReachability issues server-side GET requests to any URL SSRF oracle", [("x.py", 1)])]
        b = [self._c("u1", "medium", "URLReachability issues server-side GET requests to any URL SSRF oracle", [("y.py", 500)])]
        findings, _ = D.dedup_candidates(a, b)
        self.assertEqual(len(findings), 1)

    def test_conflicting_mechanisms_do_not_merge_at_same_location(self):
        # same file+line, shared domain words, but different vuln mechanisms => stay separate
        a = [self._c("s1", "medium", "Model userId gives no ownership check so a caller reads another user's rows", [("tool.py", 40)])]
        b = [self._c("u1", "medium", "Model userId is interpolated into SQL via f-string enabling injection", [("tool.py", 41)])]
        findings, _ = D.dedup_candidates(a, b)
        self.assertEqual(len(findings), 2)

    def test_richer_text_separates_colocated_distinct_bugs(self):
        # same vault lines + shared vocab, but a disclosure bug vs a concurrency race
        a = [dict(self._c("s1", "medium", "Process-wide Vault lets one request recover another request anonymized PII",
            [("vault.py", 31)]), violating_condition="Deanonymize reads entries from other requests with no caller scope")]
        b = [dict(self._c("u1", "medium", "Concurrent Anonymize scans assign the same placeholder to different PII values",
            [("vault.py", 32)]), violating_condition="placeholder allocation is a non-atomic check-then-append race")]
        findings, _ = D.dedup_candidates(a, b)
        self.assertEqual(len(findings), 2)

    def test_empty(self):
        findings, tally = D.dedup_candidates([], [])
        self.assertEqual(findings, [])
        self.assertEqual(sum(tally.values()), 0)


if __name__ == "__main__":
    unittest.main()
