import unittest

from tests import _bootstrap  # noqa: F401
from artrepo.model import BatchRejected, PackageRecord, Dep
from artrepo.state import RepoState


def rec(name, version, deps=(), sha=None, size=1):
    return PackageRecord(
        name=name, version=version,
        deps=tuple(Dep(n, v) for n, v in deps),
        sha256=sha or ("a" * 64), size=size,
    )


class StatePlanningTests(unittest.TestCase):
    def setUp(self):
        self.state = RepoState()

    def test_closed_batch_commits_and_advances_revision(self):
        plan = self.state.plan([rec("base", "1.0.0")], [])
        self.state.apply(plan, rev=1, txid="t1")
        plan2 = self.state.plan(
            [rec("app", "1.0.0", [("base", "1.0.0")])], [])
        self.state.apply(plan2, rev=2, txid="t2")
        self.assertEqual(self.state.rev, 2)
        self.assertEqual(set(self.state.active()), {("base", "1.0.0"), ("app", "1.0.0")})

    def test_missing_dependency_rejects_and_does_not_mutate(self):
        before = self.state.rev
        with self.assertRaises(BatchRejected) as ctx:
            self.state.plan([rec("app", "1.0.0", [("ghost", "9.9.9")])], [])
        self.assertEqual(ctx.exception.details["code"], "DEPENDENCY_CLOSURE_VIOLATION")
        self.assertEqual(self.state.rev, before)
        self.assertEqual(self.state.generations, {})

    def test_withdraw_referenced_package_rejected(self):
        p1 = self.state.plan([rec("lib", "1.0.0")], [])
        self.state.apply(p1, rev=1, txid="t1")
        p2 = self.state.plan([rec("app", "1.0.0", [("lib", "1.0.0")])], [])
        self.state.apply(p2, rev=2, txid="t2")
        with self.assertRaises(BatchRejected) as ctx:
            self.state.plan([], [("lib", "1.0.0")])
        self.assertEqual(ctx.exception.details["code"], "DEPENDENCY_CLOSURE_VIOLATION")
        self.assertEqual(self.state.rev, 2)

    def test_atomic_cutover_publish_new_and_withdraw_old_succeeds(self):
        p1 = self.state.plan([rec("old", "1.0.0")], [])
        self.state.apply(p1, rev=1, txid="t1")
        p2 = self.state.plan(
            [rec("new", "1.0.0")], [("old", "1.0.0")])
        self.state.apply(p2, rev=2, txid="t2")
        active = self.state.active()
        self.assertIn(("new", "1.0.0"), active)
        self.assertNotIn(("old", "1.0.0"), active)
        # Withdrawn coordinate is known and can be republished as a new generation.
        p3 = self.state.plan([rec("old", "2.0.0")], [])
        self.state.apply(p3, rev=3, txid="t3")
        self.assertIn(("old", "2.0.0"), self.state.active())

    def test_duplicate_active_version_rejected(self):
        p1 = self.state.plan([rec("lib", "1.0.0")], [])
        self.state.apply(p1, rev=1, txid="t1")
        with self.assertRaises(BatchRejected) as ctx:
            self.state.plan([rec("lib", "1.0.0", sha="b" * 64)], [])
        self.assertEqual(ctx.exception.details["code"], "VERSION_ALREADY_EXISTS")

    def test_empty_and_duplicate_ops_rejected(self):
        with self.assertRaises(BatchRejected):
            self.state.plan([], [])
        with self.assertRaises(BatchRejected) as ctx:
            self.state.plan([rec("a", "1"), rec("a", "1")], [])
        self.assertEqual(ctx.exception.details["code"], "DUPLICATE_PUBLISH")


if __name__ == "__main__":
    unittest.main()
