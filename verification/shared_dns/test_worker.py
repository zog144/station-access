"""Joint source-only acceptance of the actual scheduled worker and Django controller.

All provider and authoritative DNS observations are synthetic. No live DNS.
"""
import json
from contextlib import ExitStack
from unittest.mock import patch
from django.test import TestCase
from zog.network_register import scheduled_worker as worker
from zog.network_register.store import SqliteStateStore
from zog.network_register.ledger import OperationLedger
from tests.host_registry import test_dns_cutover as f
from tests.host_registry import test_dns_destinations as fixture
from zog.station_access.host_registry import dns_cutover as cutover, dns_shared as shared
from zog.station_access.host_registry import dns_destinations as destinations, dns_reconcile
from zog.station_access.host_registry.dns_evidence import selection, RegistryEvidenceSource
from zog.station_access.host_registry.models import DnsDestination, HostIdentity, ProviderCredential


class SimulatedInterruption(BaseException):
    """Process loss, not a handled provider exception."""


class SharedWorkerTests(TestCase):
    review = f.CutoverTests.review
    commit = f.CutoverTests.commit
    change = fixture.DestinationTests.change

    def setUp(self):
        fixture.DestinationTests.setUp(self)
        self.change('reserve', 'compiler')
        data = dict(self.data2, binding_id='additional-second', prefix='second.example.uk')
        self.second = DnsDestination.objects.create(
            id='additional-second', selection=data, ledger_path='second.sqlite3', enabled=True)
        selected = selection(data, allow_empty=True)
        store = SqliteStateStore(self.root/'second.sqlite3', create=True)
        ledger = OperationLedger(store, cutover.Authorization(RegistryEvidenceSource(selected, self.collector)))
        ledger.put_connection(selected.connection.owner_id, selected.connection, 0)
        ledger.put_binding(selected.connection.owner_id, selected.binding, 0)
        self.extra2 = f.Provider({}, 'a'*32)
        self.extra2.rows = []
        destinations.configure(self.config, self.second.pk, self.host.pk, 'reserve',
                               actor_id=self.admin.pk, label='compiler',
                               collector=self.collector, provider_factory=lambda _: self.extra2)
        self.receipts = self.root/'receipts'
        self.receipts.mkdir(mode=0o700)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        # Inject only the external collector/provider boundary. Both runtime
        # functions still validate actual Django rows and open actual ledgers.
        primary_runtime = shared.open_runtime
        extra_runtime = destinations.runtime
        self.stack.enter_context(patch.object(dns_reconcile, 'configuration', return_value=self.config))
        self.stack.enter_context(patch.object(shared, 'open_runtime',
            side_effect=lambda config, root, collector=None, provider_factory=None, **kw: primary_runtime(
                config, root, collector=self.collector, provider_factory=lambda _: self.provider, **kw)))
        def open_extra(destination, root, collector=None, provider_factory=None, **kw):
            p = self.extra if destination.pk == 'additional' else self.extra2
            return extra_runtime(destination, root, collector=self.collector,
                                 provider_factory=lambda _: p, **kw)
        self.stack.enter_context(patch.object(destinations, 'runtime', side_effect=open_extra))

    def run_cycle(self, **kw):
        return worker.run_scheduled(self.receipts, **kw)

    def writes(self):
        return [list(p.calls) for p in (self.provider, self.extra, self.extra2)]

    def operations(self, path):
        store = SqliteStateStore(path)
        with store.transaction():
            return store.all('operation')

    def snapshot(self):
        paths = [self.root/('dns-ledger-'+self.reviewed['review_id']+'.sqlite3'),
                 self.root/'additional.sqlite3', self.root/'second.sqlite3']
        result = []
        for path in paths:
            store = SqliteStateStore(path)
            with store.transaction():
                result.append((store.all('record'), store.all('operation')))
        return result

    def test_inspect_all_three_scopes_then_apply_and_idempotent_manual(self):
        before = self.snapshot()
        result = self.run_cycle()
        self.assertEqual(result['mode'], 'inspect')
        self.assertEqual(result['status'], 'succeeded', result)
        self.assertEqual(sum(result['counts'].values()), 3)
        self.assertEqual(self.writes(), [[], [], []])
        self.assertEqual(self.snapshot(), before)
        result = self.run_cycle(inspect_only=False)
        self.assertEqual(result['counts'], {'synchronized': 3})
        self.assertEqual(self.writes(), [[('update','legacy-record')], [('create','created')], [('create','created')]])
        self.assertEqual(dns_reconcile.reconcile(self.config), {'synchronized': 3})
        self.assertEqual([len(c) for c in self.writes()], [1,1,1])
        self.assertEqual(self.run_cycle()['counts'], {'no-op': 3})

    def test_overlap_during_last_destination_excludes_manual_and_reverse(self):
        rejected = []
        def manual_overlap():
            with self.assertRaises(BlockingIOError):
                dns_reconcile.reconcile(self.config)
            rejected.append(True)
        self.extra2.on_list = manual_overlap
        result = self.run_cycle()
        self.assertEqual(result['status'], 'succeeded', result)
        self.assertEqual(rejected, [True])
        self.assertEqual(self.writes(), [[],[],[]])
        busy = []
        self.extra2.on_list = lambda: busy.append(self.run_cycle())
        self.assertEqual(dns_reconcile.reconcile(self.config), {'synchronized': 3})
        self.assertEqual(len(busy), 1)
        self.assertEqual(busy[0]['status'], 'busy')
        self.assertEqual(busy[0]['reason'], 'controller-busy')
        self.assertEqual(busy[0]['counts'], {})
        self.assertEqual([len(c) for c in self.writes()], [1,1,1])

    def test_interrupted_additional_dispatch_retains_start_and_recovers_without_rewrite(self):
        self.extra.error = SimulatedInterruption()
        with self.assertRaises(SimulatedInterruption):
            self.run_cycle(inspect_only=False)
        starts = list(self.receipts.glob('*.started.json'))
        self.assertEqual(len(starts), 1)
        self.assertEqual(list(self.receipts.glob('*.result.json')), [])
        original = starts[0].read_bytes()
        self.assertEqual(self.writes(), [[('update','legacy-record')], [('create','created')], []])
        ops = self.operations(self.root/'additional.sqlite3')
        self.assertEqual(len(ops), 1)
        self.assertEqual(ops[0]['state'], 'dispatching')
        original_id = ops[0]['request_id']
        self.extra.error = None
        result = self.run_cycle(inspect_only=False)
        self.assertEqual(result['status'], 'succeeded', result)
        self.assertEqual([len(c) for c in self.writes()], [1,1,1])
        ops = self.operations(self.root/'additional.sqlite3')
        self.assertEqual(len(ops), 1)
        self.assertEqual(ops[0]['request_id'], original_id)
        self.assertEqual(ops[0]['state'], 'succeeded')
        self.assertEqual(starts[0].read_bytes(), original)
        self.assertEqual(len(list(self.receipts.glob('*.started.json'))), 2)
        self.assertEqual(len(list(self.receipts.glob('*.result.json'))), 1)
        self.assertFalse((self.receipts/(json.loads(original)['run_id']+'.result.json')).exists())

    def test_pause_and_revoked_evidence_never_write(self):
        cutover.pause(self.config)
        before = self.snapshot()
        self.assertEqual(self.run_cycle()['status'], 'paused')
        self.assertEqual(self.run_cycle(inspect_only=False)['status'], 'paused')
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.writes(), [[],[],[]])
        cutover.resume(self.config, **self.kw)
        HostIdentity.objects.filter(host=self.host).update(status='revoked')
        self.assertIn(self.run_cycle()['status'], ('blocked','attention'))
        self.assertEqual(self.run_cycle(inspect_only=False)['status'], 'attention')
        self.assertEqual(self.writes(), [[],[],[]])

    def test_changed_credential_revision_blocks_both_modes(self):
        ProviderCredential.objects.filter(pk=self.credential.pk).update(revision=2)
        before = self.snapshot()
        for inspect in (True,False):
            self.assertIn(self.run_cycle(inspect_only=inspect)['status'], ('blocked','attention'))
        self.assertEqual(self.writes(), [[],[],[]])
        self.assertEqual(self.snapshot(), before)
