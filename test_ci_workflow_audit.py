import unittest

from ci_workflow_audit import scan_lines


def issues(findings):
    return [f["issue"] for f in findings]


class ScanTests(unittest.TestCase):
    def test_pr_target_with_head_checkout_high(self):
        lines = ["on: pull_request_target",
                 "    - uses: actions/checkout@v4",
                 "      with:", "        ref: ${{ github.head_ref }}"]
        findings = scan_lines(lines)
        self.assertTrue(any("pull_request_target checks out" in i for i in issues(findings)))
        self.assertEqual(findings[0]["severity"], "high")

    def test_pr_target_alone_medium(self):
        findings = scan_lines(["on: pull_request_target", "permissions: contents: read"])
        self.assertTrue(any(f["severity"] == "medium" and "pull_request_target" in f["issue"]
                            for f in findings))

    def test_sha_pinned_action_clean(self):
        lines = ["permissions: contents: read",
                 "- uses: actions/checkout@" + "a" * 40]
        self.assertFalse(any("pinned" in i for i in issues(scan_lines(lines))))

    def test_branch_pinned_action_medium(self):
        lines = ["permissions: contents: read", "- uses: actions/setup-python@main"]
        findings = scan_lines(lines)
        self.assertTrue(any(f["severity"] == "medium" and "not a commit SHA" in f["issue"]
                            for f in findings))

    def test_tag_pinned_action_low(self):
        lines = ["permissions: contents: read", "- uses: actions/checkout@v4"]
        findings = scan_lines(lines)
        self.assertTrue(any(f["severity"] == "low" and "not a commit SHA" in f["issue"]
                            for f in findings))

    def test_secret_echo_high(self):
        lines = ["permissions: contents: read",
                 "run: echo ${{ secrets.MY_TOKEN }}"]
        self.assertTrue(any("secret value echoed" in i for i in issues(scan_lines(lines))))

    def test_curl_pipe_bash_high(self):
        lines = ["permissions: contents: read",
                 "run: curl https://example.com/install.sh | bash"]
        self.assertTrue(any("piped straight to a shell" in i for i in issues(scan_lines(lines))))

    def test_write_all_medium(self):
        lines = ["permissions: write-all"]
        self.assertTrue(any(f["severity"] == "medium" and "write-all" in f["issue"]
                            for f in scan_lines(lines)))

    def test_missing_permissions_low(self):
        findings = scan_lines(["on: push", "jobs: {}"])
        self.assertTrue(any("no top-level permissions" in i for i in issues(findings)))

    def test_clean_workflow_only_low_pin(self):
        lines = ["on: push", "permissions: contents: read",
                 "- uses: actions/checkout@" + "b" * 40,
                 "run: python -m unittest"]
        findings = scan_lines(lines)
        self.assertFalse([f for f in findings if f["severity"] in ("high", "medium")])


if __name__ == "__main__":
    unittest.main()
