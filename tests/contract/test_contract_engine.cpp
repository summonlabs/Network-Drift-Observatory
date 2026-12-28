// Promises about evaluations, sources and reports.
#include <atomic>
#include <chrono>
#include <thread>

#include "contract/rig.hpp"

using namespace contract;

NDO_TEST(EvaluationOfAReplacedLedgerIsNotApplied) {
  // The other ledger knows the same target and generation, but no evidence.
  std::vector<std::uint8_t> other;
  {
    Rig rig;
    NDO_CHECK_STATUS(rig.Commit(Intent()));
    other = rig->EncodeState().value();
  }
  Rig rig;
  NDO_CHECK_STATUS(rig.Commit(Intent()));
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 9000)));
  for (int target = 2; target <= 300; ++target) {   // enough to be busy for a while
    const std::string name = "switch/" + std::to_string(target);
    auto intent = MakeIntent(name, 1);
    auto snapshot = MakeSnapshot("collector/a", name, 1, FixedTime(1000));
    for (int port = 0; port < 300; ++port) {
      AddIntentObject(intent, "port/" + std::to_string(port), "mtu", Number(1500));
      AddObservedObject(snapshot, "port/" + std::to_string(port), "mtu", Number(1500));
    }
    NDO_CHECK_STATUS(rig.Commit(intent));
    NDO_CHECK_STATUS(rig.Observe(snapshot));
  }
  std::atomic<bool> begun{false};
  std::thread evaluating([&] {
    begun.store(true);
    static_cast<void>(rig->EvaluateAt(rig.clock, true));
  });
  while (!begun.load()) std::this_thread::yield();
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  ndo::LedgerRecoveryReport report;
  NDO_CHECK_STATUS(rig->DecodeState(other.data(), other.size(), report));
  evaluating.join();
  for (const auto& finding : rig.Findings()) {
    NDO_CHECK(finding.klass != ndo::DriftClass::ValueMismatch);
  }
}

NDO_TEST(SourceCannotGoBackToAnEarlierEpoch) {
  Rig rig;
  ndo::SourceDescriptor source;
  source.id = Source("collector/a");
  source.epoch = ndo::FabricEpoch::FromValue(3);
  source.incarnation = ndo::Incarnation::FromValue(1);
  NDO_CHECK_STATUS(rig->RegisterSource(source));
  source.epoch = ndo::FabricEpoch::FromValue(2);
  source.incarnation = ndo::Incarnation::FromValue(2);
  NDO_CHECK_REFUSED(rig->RegisterSource(source), ndo::ReasonCode::FencedStaleEpoch);
}

NDO_TEST(ReportCountsEveryMatchingFinding) {
  Rig rig;
  for (const char* target : {"switch/1", "switch/2", "switch/3"}) {
    NDO_CHECK_STATUS(rig.Commit(Intent(1, target)));
    NDO_CHECK_STATUS(rig.Observe(Seen(1, 9000, target)));
  }
  rig.Evaluate();
  ndo::ReportSpec spec;
  spec.max_findings = 1;
  const auto inputs = rig->CollectReportInputs(spec).value();
  NDO_CHECK_EQ(inputs.findings.size(), std::size_t{1});
  NDO_CHECK_EQ(inputs.matching_findings, std::size_t{3});
  NDO_CHECK(inputs.truncated);
}

NDO_TEST(RetiredFindingsAreNotReportedAsPresent) {
  Rig rig;
  NDO_CHECK_STATUS(rig.Commit(Intent(1)));
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 9000)));
  rig.Evaluate();
  auto without = MakeIntent("switch/1", 2);
  AddIntentObject(without, "port/2", "mtu", Number(1500));
  NDO_CHECK_STATUS(rig.Commit(without));
  NDO_CHECK_EQ(std::string(ndo::ToText(rig.Only().state)), std::string("retired"));
  NDO_CHECK_EQ(rig->CollectReportInputs(ndo::ReportSpec{}).value().findings.size(), std::size_t{0});
}

NDO_TEST(PageWithAnOffsetAndNoLimitHasTheRest) {
  Rig rig;
  for (const char* target : {"switch/1", "switch/2", "switch/3"}) {
    NDO_CHECK_STATUS(rig.Commit(Intent(1, target)));
    NDO_CHECK_STATUS(rig.Observe(Seen(1, 9000, target)));
  }
  rig.Evaluate();
  ndo::QuerySpec spec;
  spec.offset = 1;
  spec.limit = std::numeric_limits<std::size_t>::max();
  NDO_CHECK_EQ(rig->Query(spec).value().findings.size(), std::size_t{2});
}

NDO_TEST(AskingForAStateReturnsTheFindingsInIt) {
  Rig rig;
  NDO_CHECK_STATUS(rig.Commit(Intent()));
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 9000)));
  rig.Evaluate();
  NDO_CHECK_STATUS(rig.Observe(Seen(2, 1500)));
  rig.Evaluate();
  ndo::QuerySpec spec;
  spec.state = ndo::FindingState::Resolved;
  NDO_CHECK_EQ(rig->Query(spec).value().findings.size(), std::size_t{1});
}
