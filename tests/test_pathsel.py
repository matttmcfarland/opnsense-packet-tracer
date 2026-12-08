import importlib.machinery
import importlib.util
import os
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

EXPLAIN = """PATH-SELECTION: TCP 192.168.1.33 -> 203.0.113.52:443
  calls: yes
  result: calls via Prefer_WAN1 -- call signalling (Zoom) -> WAN1 (MOS WAN1 4.40, WAN2 4.40)
  calls chose wan1 789 s ago (initial)
"""


def load_module():
    loader = importlib.machinery.SourceFileLoader('packet_tracer', os.path.join(REPO, 'packet-tracer'))
    spec = importlib.util.spec_from_loader('packet_tracer', loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class FakeBox:
    def __init__(self, descr):
        self.descr = descr

    def rule_descr(self, r):
        assert r is not None
        return self.descr


class Base(unittest.TestCase):
    def setUp(self):
        self.pt = load_module()
        self.orig_run = self.pt.run
        self.orig_missing = self.pt.PATHSEL_MISSING
        self.pt.PATHSEL_MISSING = False
        self.captured = []
        self.reply = EXPLAIN

        def fake_run(cmd):
            self.captured.append(cmd)
            return self.reply

        self.pt.run = fake_run

    def tearDown(self):
        self.pt.run = self.orig_run
        self.pt.PATHSEL_MISSING = self.orig_missing

    def pkt(self, af=4, proto=6, dport=443):
        return self.pt.Packet(af, proto, '192.168.1.33', '203.0.113.52', dport=dport)


class ParseExplainTest(Base):
    def test_parses(self):
        p = self.pt.parse_explain(EXPLAIN)
        self.assertEqual(p['class'], 'calls')
        self.assertEqual(p['via'], 'Prefer_WAN1')
        self.assertEqual(p['reason'],
                         'call signalling (Zoom) -> WAN1 (MOS WAN1 4.40, WAN2 4.40)')
        self.assertEqual(p['steps'], ['calls: yes'])
        self.assertEqual(p['notes'], ['calls chose wan1 789 s ago (initial)'])

    def test_no_header(self):
        with self.assertRaises(ValueError):
            self.pt.parse_explain('calls: yes\nresult: calls via X -- y')

    def test_no_result_line(self):
        with self.assertRaises(ValueError):
            self.pt.parse_explain('PATH-SELECTION: TCP 1.1.1.1 -> 2.2.2.2\n  calls: yes')

    def test_bad_result_line(self):
        with self.assertRaises(ValueError):
            self.pt.parse_explain('PATH-SELECTION: TCP 1.1.1.1 -> 2.2.2.2\n  result: calls to X -- y')


class RunExplainTest(Base):
    def test_inapplicable(self):
        self.assertIsNone(self.pt.run_explain(self.pkt(af=6)))
        self.assertIsNone(self.pt.run_explain(self.pkt(proto=1)))
        self.assertEqual(self.captured, [])

    def test_command(self):
        self.assertEqual(self.pt.run_explain(self.pkt()), EXPLAIN)
        self.assertEqual(self.captured[0],
                         ['/usr/local/sbin/configctl', 'pathsel', 'explain', 'tcp',
                          '192.168.1.33', '203.0.113.52', '443'])

    def test_command_udp_no_dport(self):
        self.pt.run_explain(self.pkt(proto=17, dport=None))
        self.assertEqual(self.captured[0],
                         ['/usr/local/sbin/configctl', 'pathsel', 'explain', 'udp',
                          '192.168.1.33', '203.0.113.52'])

    def test_missing_flags_once(self):
        self.reply = 'pathsel: not installed'
        self.assertIsNone(self.pt.run_explain(self.pkt()))
        self.assertTrue(self.pt.PATHSEL_MISSING)
        self.pt.run_explain(self.pkt())
        self.assertEqual(len(self.captured), 1)


class CheckTest(Base):
    def e(self, cls, via):
        return {'class': cls, 'via': via, 'reason': 'r', 'steps': [], 'notes': []}

    def test_calls_ok(self):
        self.assertIsNone(self.pt.pathsel_check(
            self.e('calls', 'Prefer_WAN1'), 'pathsel-calls-zoom to Prefer_WAN1 only'))

    def test_calls_via_must_match_exactly(self):
        self.assertIsNotNone(self.pt.pathsel_check(
            self.e('calls', 'Prefer_WAN1'), 'pathsel-calls-zoom to Prefer_WAN10 only'))

    def test_calls_wrong_prefix(self):
        self.assertIsNotNone(self.pt.pathsel_check(
            self.e('calls', 'Prefer_WAN1'), 'allow-lan to Prefer_WAN1 x'))

    def test_bulk_ok(self):
        self.assertIsNone(self.pt.pathsel_check(
            self.e('bulk', 'Prefer_WAN1'), 'pathsel-bulk: bulk traffic to WAN1'))

    def test_bulk_wrong(self):
        self.assertIsNotNone(self.pt.pathsel_check(self.e('bulk', 'x'), 'pathsel-bulk no colon'))

    def test_steered_ok(self):
        self.assertIsNone(self.pt.pathsel_check(
            self.e('steered', 'Prefer_WAN1'), 'pathsel-steer to Prefer_WAN1 only'))

    def test_steered_excludes_calls_and_bulk(self):
        self.assertIsNotNone(self.pt.pathsel_check(
            self.e('steered', 'Prefer_WAN1'), 'pathsel-calls-zoom to Prefer_WAN1 only'))
        self.assertIsNotNone(self.pt.pathsel_check(
            self.e('steered', 'Prefer_WAN1'), 'pathsel-bulk: to Prefer_WAN1 only'))

    def test_steered_not_pathsel(self):
        self.assertIsNotNone(self.pt.pathsel_check(self.e('steered', 'x'), 'allow-lan to x only'))

    def test_default_ok(self):
        self.assertIsNone(self.pt.pathsel_check(self.e('default', 'x'), 'allow-lan to x only'))
        self.assertIsNone(self.pt.pathsel_check(self.e('default', 'x'), ''))
        self.assertIsNone(self.pt.pathsel_check(self.e('default', 'x'), None))

    def test_default_pathsel_rule(self):
        self.assertIsNotNone(self.pt.pathsel_check(self.e('default', 'x'), 'pathsel-calls-zoom'))

    def test_unknown_class(self):
        self.assertEqual(self.pt.pathsel_check(self.e('weird', 'x'), 'pathsel-calls-zoom'),
                         'unknown pathsel class weird')

    def test_message(self):
        msg = self.pt.pathsel_check(self.e('calls', 'Prefer_WAN1'), 'allow-lan')
        self.assertEqual(msg,
                         'pathsel explain says calls via Prefer_WAN1, but pf decided by "allow-lan"')

    def test_message_no_descr(self):
        msg = self.pt.pathsel_check(self.e('calls', 'Prefer_WAN1'), '')
        self.assertEqual(msg, 'pathsel explain says calls via Prefer_WAN1, '
                              'but pf decided by a rule without a description')


class PhaseTest(Base):
    def test_info(self):
        p = self.pt.pathsel_phase(self.pt.parse_explain(EXPLAIN),
                                  'pathsel-calls-zoom to Prefer_WAN1 only')
        self.assertEqual(p.type, 'PATH-SELECTION')
        self.assertEqual(p.subtype, 'pathsel calls')
        self.assertEqual(p.result, 'INFO')
        self.assertEqual(p.config, ['calls via Prefer_WAN1'])
        self.assertEqual(p.info, ['calls: yes',
                                  'why: call signalling (Zoom) -> WAN1 (MOS WAN1 4.40, WAN2 4.40)',
                                  'calls chose wan1 789 s ago (initial)'])

    def test_warn(self):
        p = self.pt.pathsel_phase(self.pt.parse_explain(EXPLAIN), 'allow-lan')
        self.assertEqual(p.result, 'WARN')
        self.assertEqual(p.info[-1],
                         'WARNING: pathsel explain says calls via Prefer_WAN1, '
                         'but pf decided by "allow-lan"')


class StepTest(Base):
    def tracer(self, descr, pathsel=True):
        t = self.pt.Tracer.__new__(self.pt.Tracer)
        t.box = FakeBox(descr)
        t.phases = []
        t.summary = {}
        t.pathsel = pathsel
        return t

    def test_off(self):
        t = self.tracer('x', pathsel=False)
        t.pathsel_step(self.pkt(), None)
        self.assertEqual(t.phases, [])
        self.assertEqual(self.captured, [])

    def test_missing(self):
        self.pt.PATHSEL_MISSING = True
        t = self.tracer('x')
        t.pathsel_step(self.pkt(), None)
        self.assertEqual(t.phases, [])

    def test_unparseable(self):
        self.reply = 'PATH-SELECTION: TCP 1.1.1.1 -> 2.2.2.2\n  calls: yes'
        t = self.tracer('x')
        t.pathsel_step(self.pkt(), None)
        self.assertEqual(t.phases, [])

    def test_consistent(self):
        t = self.tracer('pathsel-calls-zoom to Prefer_WAN1 only')
        t.pathsel_step(self.pkt(), object())
        self.assertEqual(len(t.phases), 1)
        self.assertEqual(t.phases[0].result, 'INFO')
        self.assertEqual(t.summary, {'path-selection': 'calls via Prefer_WAN1'})

    def test_warn(self):
        t = self.tracer('allow-lan')
        t.pathsel_step(self.pkt(), object())
        self.assertEqual(t.summary['path-selection'], 'calls via Prefer_WAN1')
        self.assertEqual(t.summary['path-selection-warning'],
                         'pathsel explain says calls via Prefer_WAN1, but pf decided by "allow-lan"')

    def test_rule_none_uses_empty_descr(self):
        t = self.tracer('whatever')
        t.pathsel_step(self.pkt(), None)   # rule_descr must not be called
        self.assertIn('path-selection-warning', t.summary)


pt = load_module()


class AppClass(unittest.TestCase):
    """TCP to an app's DNS-learned address -> pathsel-app-<policy> rule."""
    APP = {"class": "app", "via": "Bulk", "reason": "app Steam: throughput over both WANs (learned from DNS)",
           "steps": ["calls: no", "app: yes (Steam)"], "notes": []}

    def test_consistent(self):
        self.assertIsNone(pt.pathsel_check(self.APP, "pathsel-app-throughput: throughput apps to Bulk (opt1, above x)"))

    def test_inconsistent(self):
        self.assertIsNotNone(pt.pathsel_check(self.APP, "pathsel-bulk: round-robin per connection for bulk hosts"))
        self.assertIsNotNone(pt.pathsel_check(self.APP, "allow-lan-internet-any"))


if __name__ == '__main__':
    unittest.main()
